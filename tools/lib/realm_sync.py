"""`papaia-ctl realm sync`: clients, roles and exchange scopes of the realm from declarations.

The core is the only writer of realm-wide objects. This module derives them from three
sources and reconciles the live `papaia` realm with them, idempotently:

- the naming register (`names_register.json`, a snapshot of the platform kit's register:
  every client, audience, role and service account with its owning repository, and the
  exchange scope the kit builds for each audience, read through `kit_names`);
- the `exposes:` sections of the installed modules (active add-ons): the roles they
  declare, the audiences they serve, `delegation` and `service_accounts`;
- `$PAPAIA_CONFIG_DIR/security/pairings.yaml`: which client may exchange tokens for which
  audience. Only confirmed pairings count; a pairing waiting for approval assigns nothing,
  and a confirmed write pairing (effect `w` or `d`) names two different host accounts
  (`requested_by`, `confirmed_by`; `pairing_approval` writes the file), or the same one
  while `approvals.four_eyes` is off (ADR 0042, ADR 0047; `counted_pairings`). A pairing may name
  `roles`: realm roles of the person that may reach the audience in a token the client
  exchanges (ADR 0040).

The core serves audiences of its own under its profiles: `papaia-people` (the people
lookup, profile `people`, lib/people_account.py) is a bearer-only resource server for
persons only, and only `assist-gate` (people lookup) and `papaia-studio-gateway` (group
members for share notices) may exchange for it, with effect x (security 1.4, RE-98).

What it manages:

- every register client of an installed module, and the resource-server client of every
  registered audience a module declares: attribute `papaia.managed=true` (a fixed value,
  so client policies can name it; no wildcard), `papaia.owner=<module>`,
  `fullScopeAllowed: false`, no implicit flow, no password grant, token exchange only
  where the register grants it;
- one client scope `aud-<audience>` per audience of a confirmed pairing, with exactly one
  audience mapper and no role scope mapping (also when an existing scope is adopted) but
  the realm roles every client holding the scope declares in its pairing (ADR 0040; never
  `papaia-admin`, nor a role whose composite reaches beyond that set or into client
  roles); every such scope (sign-in and service-account scopes included) also carries the
  `roles` mapper of `papaia-person`, which shows only the realm roles of the token scope
  (the ones `realm_access` names) as the flat claim `roles`, and the scopes of
  `papaia-studio`, `papaia-studio-builder-mcp` and `mcp-qdrant` a `groups` mapper (full
  paths, access token and introspection only), no other one; a managed client's optional scopes are
  exactly its confirmed pairings (at most 12), never a default scope; an `aud-*` scope is
  removed from the realm's default scopes and from every unmanaged client that can obtain
  a token;
- `offline_access` only at `flow-engine` and `assist-gate`, and only when Flow or the
  assistant declare `delegation` with purposes of their own; it is removed from every other
  client and from the realm's default scopes;
- `person_id` (the Keycloak user id, claim of one client mapper, access token and
  introspection only) in every token of a managed client that issues tokens for persons,
  so a token exchanged for a module audience names the person; Flow's console gets it from
  `papaia-person`; no other managed client maps it (bearer-only clients, service accounts);
- the scopes every managed client shares (Keycloak's default scopes and `offline_access`)
  map no role, except `offline_access` its own role, which is no composite, and carry no
  mapper that adds a role or an audience (Keycloak's audience resolve mapper of `roles`
  stays: no client role reaches a managed client's token scope);
- the declared module roles and the platform roles `papaia-admin`, `papaia-auditor`,
  `papaia-confirm`, `papaia-legal-hold`; each declared `<module>-admin` role joins
  `papaia-admin` once and is marked `papaia.admin-composite=added`; a marked role an
  operator took out of the composite by hand stays out (a note names it); `papaia-admin`
  never includes `papaia-auditor`, `papaia-operator`, `papaia-legal-hold` or
  `agentgateway-editor` (separation of duties);
- the token scope of each sign-in client: its module's roles, the roles of every
  `visible_for_roles` of a page that exist, the roles a module's widgets name among its
  own and `papaia-confirm`. `papaia-admin` never enters it, nor
  any role whose composite reaches beyond that set or into client roles: an admin's token
  of a module client carries that module's admin role and nothing of `realm-management`;
- no client-level mapper on a managed client that adds an audience or a role, and no
  `oidc-claims-param-token-mapper` (it takes claims from the request) on a managed client
  or a shared scope;
- no exchange client but the chain holder is an audience: no scope `aud-<client>` and no
  audience mapper naming it, anywhere in the realm (`flow-engine` included);
- Data's two clients: the chain holder `papaia-data` signs nobody in and carries the
  attribute `papaia.chain-holder=true`; `papaia-data-ui`, the sign-in client of Data's own
  interface, authenticates with `private_key_jwt` (Keycloak's `client-jwt`; the module
  registers its own public key through `client_keys`; undeclared, the sync leaves a
  registered key in place). No other client carries
  the attribute, whatever its value: the sync removes it (`--check` reports it);
- the client policies the identity provider enforces: per pair of `aud-*` scopes of one
  client a policy `papaia-one-aud-<x>-<y>` that rejects a sign-in or an exchange asking
  for both (`reject-request`); Data's `data-chain` for the client named by
  `papaia.chain-holder=true` (the subject token's `azp` is one of Data's
  `upstream_origins`, first delivery only Studio, and its `aud` is exactly
  `papaia-data`), `data-self` for every other Data client
  (only an own session token of `papaia-data-ui` that carries no `aud-*` scope yet: one
  hop) and, with `aud-papaia-studio`, `data-handover`; per person-only audience (Data, the
  knowledge map, module APIs for Me, any audience declared `identity: [person]`) no
  `client_credentials` and no exchange without `sid`. Other policies and profiles of
  the realm are left as they are;
- Flow's console `flow-console`: `private_key_jwt` (Keycloak holds the public key Flow
  declares in `client_keys`; the sync writes no private key material), the shared person scope
  `papaia-person` and Keycloak's `roles` scope (Flow reads module roles from
  `realm_access`) as its default scopes, `aud-flow` as an optional sign-in scope while
  Flow serves `flow`, and pairings only for the task sources `papaia-data` and
  `papaia-studio` and for `papaia-prefs` (the language and appearance its frame reads and
  writes); no client with token exchange keeps an `aud-*` default scope;
- Flow's command line `flow-cli`, public with the device flow and without token exchange:
  `aud-flow` as an optional sign-in scope while Flow serves `flow`, and no other `aud-*`
  scope;
- the assistant's API `assist-api`, a sign-in client that is its own audience:
  `aud-assist-api` as an optional sign-in scope while the assistant serves `assist-api`,
  so the token of its own sign-in names it; never a default scope;
- a client role of a managed client includes no role but other roles of that client:
  Keycloak puts a client's own roles, with their composites, into its token scope
  whatever `fullScopeAllowed` says;
- the name list of the Paperless gate, `$PAPAIA_CONFIG_DIR/security/paperless-gate/
  users.json`: the user names of the active persons (no service account) that hold a
  role of the module serving `mcp-paperless`, directly, through a group or through a
  composite. It is rewritten when the realm changes, so an account that is deleted,
  deactivated or loses the role is gone after the next run, and compared again after a
  run that changed the realm: a new role of the module joins `papaia-admin` in that run,
  and the administrators are on the list right after it. It is removed when no module
  serves `mcp-paperless` any more. Keycloak's accounts are read with the master admin
  (the sync account holds no `view-users`); the list is the only thing that reads them.
  With an external identity provider the list follows the names the operator keeps in
  `security/paperless-gate-users.yaml` instead (lib/paperless_gate_users.py).
- the scope `<module>:approval.decide` of an add-on that names `decision_clients[]`
  (lib/decision_clients.py), without mapper or role, as an optional scope of these clients
  and of no other; it goes with the declaration. A scope of that form that no add-on declares
  and the sync never managed is left as it is;
- the public keys of module clients (`client_keys[]` of a manifest, lib/client_keys.py):
  for each client the module owns and declares, `client-jwt` and exactly the public JWK
  set of the file the module wrote to its add-on configuration folder; a changed file is
  applied on the next run or by `papaia-ctl realm keys apply <module>`. A file that is
  refused, whatever its fault, counts as no key for that client; the run applies the rest;
- the sign-in addresses of module clients (`client_addresses[]` of a manifest, addon_api
  18, lib/client_addresses.py): for each confidential client the module owns and declares,
  exactly the declared redirect URIs, web origin, post-logout redirects and back-channel
  logout URL, as exact paths on the host of one of the module's own interfaces. They are
  the client's configured hosts for the hardening step; when the declaration goes, so do
  the addresses (ADR 0028);
- one client per declared service account (`svc-<module>-<purpose>`): client_credentials
  with `private_key_jwt` only, the key pair in the configuration directory, only the
  declared audiences (`aud-*` optional scopes) and roles, owner, deputy and rotation
  recorded; undeclared service accounts are removed. The service-account users' roles
  and groups and the realm's event settings (last use = CLIENT_LOGIN events) are
  changed with the master admin, which the sync account cannot.
- the `azp` allow-list of `prefs` (profile `me`, lib/me_area.py),
  `$PAPAIA_CONFIG_DIR/security/azp/azp-allowlist.json`: the clients of the confirmed
  pairings with `papaia-prefs` that are assigned, written after the realm and removed when
  the profile is off. The manager is on it by a platform pairing (`papaia-manager` ->
  `papaia-prefs`, effect r; a write is an ordinary write pairing), and so is every
  service account that declares the audience, with the effect read only. With an external
  identity provider no realm is synced, and the list follows the confirmed pairings whose
  sides are both installed (Fidonis/papaia#448).
  `papaia-me` -> `papaia-audit` (effect x) is a platform pairing like
  the manager's, set while the profiles `me` and `audit` are both on. `papaia-me` ->
  `papaia-connect` is a pairing of the bill of materials with exactly the effects r
  and d, a write pairing like any other (`PAIRING_EFFECTS`, lib/me_connect.py).
  `papaia-me` -> `mcp-qdrant` (the person's own documents in the search server) holds
  exactly r, w and d the same way, and so does `papaia-manager` -> `papaia-connect` (the
  accounts a service owns). The manager is a client of the realm template: its pairing takes
  effect while the profile `manager` is on (`me_connect.template_pairs`), and the sync keeps
  the one scope on the client.
- the `azp` allow-list of the knowledge map (profile `knowledge-map`,
  lib/knowledge_map_access.py), `$PAPAIA_CONFIG_DIR/security/knowledge-map/
  azp-allowlist.json`: the chat client `librechat` while its profile is on and the clients
  of the assigned confirmed pairings with `mcp-knowledge-map`, written after the realm and
  removed when the profile is off.
- one `azp` allow-list per audience an active add-on declares in `exposes`
  (lib/addon_azp.py), `$PAPAIA_CONFIG_DIR/security/addon-azp/<audience>/
  azp-allowlist.json`: the clients of the assigned confirmed pairings with that audience,
  written after the realm; the list of an audience no active add-on declares is removed.
  The workplace's module API and the search server of `rag` (`mcp-qdrant`, its client
  effects) read theirs from the same place. With an external identity provider the lists
  follow the confirmed pairings whose sides are both installed.
- the platform catalog, rendered again after the lists (`refresh_catalog`): `azp` of each
  entry names the clients of the pairings with its audience that this plan assigns
  (`installation_plan`, lib/catalog.py; Fidonis/papaia#880).

Every input is checked before the first write: a rejected declaration changes nothing. A
second run reports 0 changes; `--check` compares without writing and reports every
deviation. Every write is one `papaia.audit/1` row in the core's audit outbox.

Credentials. Every `realm sync` and every `--check` reads the master admin password from
the Keycloak `.env` and signs in with it, to check (and with `realm sync` create or
realign) the sync account; the `keycloak_role_sync` step before it on every start uses
the master admin as well. The reconcile itself, every change derived from declarations
and pairings, runs with a token of the service account `svc-papaia-realm-sync` of the
`papaia` realm, not with a master token: that is what the dedicated account limits, and
its rows carry an identity of their own. It does not keep the master password off the
start path. The account holds `manage-clients` and `manage-realm` of the `papaia` realm's
`realm-management`, nothing in the master realm. `manage-realm` is needed to create roles,
composites and role scope mappings, and it lets the account grow into `realm-admin` of the
`papaia` realm (for example through a partial import), so its secret is a second
persistent secret of that reach. Every run checks with the master admin that the account
holds exactly these rights, in its role mappings and its token scope, that its user is in
no group and that Keycloak's `service_account` scope maps no role; `--check` reports a
deviation, `realm sync` removes an extra mapping or membership. Before any write, the
composites of the target rights (and of the realm's default roles) are expanded; one
that reaches further fails `--check` and stops `realm sync` without a write. No client
secret is read, printed or written by this module, except the sync account's own secret,
which lives in the Keycloak `.env`.

Clients of the realm template (LibreChat, LiteLLM, oauth2-proxy, LocalAI, the manager, the
RAG resource servers) stay with `keycloak_role_sync` until their modules declare themselves.

Realm hardening (`realm_hardening`): the realm settings of the security profile, no password
grant and no implicit flow at any client, PKCE S256 at public clients, redirect URIs only
of the configured hosts, and the client policy `papaia-hardening` for managed clients,
which is written last, once every managed client carries PKCE S256.
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import itertools
import json
import os
import pwd
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml

from . import (
    chat_relay,
    chat_servers,
    common,
    config_owner,
    delegation_lifetime,
    deployment,
    exposes,
    kit_names,
    memory_profile,
    name_layers,
    uninstall_journal,
)
from . import client_addresses as ca
from . import client_keys as ck
from . import decision_clients as dc
from . import keycloak_role_sync as kcs
from . import realm_hardening as rh
from . import service_account_keys as sak

REGISTER_PATH = Path(__file__).with_name("names_register.json")
REGISTER_FORMAT = "papaia.names-register-snapshot/1"
PAIRINGS_FORMAT = "papaia.pairings/1"

SYNC_CLIENT = "svc-papaia-realm-sync"
# Core accounts the realm sync keeps outside the module declarations: its own, the one
# of papaia-lifecycle (lib/lifecycle_account.py), the one of papaia-people
# (lib/people_account.py), the report account of papaia-audit
# (lib/audit_report_account.py) and the RAG ingester's account at the connection registry
# (lib/rag_ingest_account.py). Keycloak's `admin-permissions` client (admin permissions
# switched on for papaia-lifecycle) carries a service account Keycloak needs for its
# authorization settings.
CORE_ACCOUNTS = frozenset(
    {
        SYNC_CLIENT,
        "svc-papaia-lifecycle",
        "svc-papaia-people",
        "svc-papaia-audit-report",
        # The RAG ingester's account at the connection registry (lib/rag_ingest_account.py).
        "svc-rag-ingest",
        "admin-permissions",
    }
)
SYNC_SECRET_KEY = "KC_REALM_SYNC_CLIENT_SECRET"
# Measured against Keycloak 26.7.0: manage-clients creates clients and client scopes and
# changes the realm's default scopes; creating realm roles, adding composites and mapping
# realm roles into a client's scope are refused (403) without manage-realm. manage-realm
# is not a narrow right: it allows a partial import, so the account can grant itself
# realm-admin of the papaia realm (not of the master realm). The master admin is used on
# every run anyway (account check); the account keeps the reconcile on a papaia-realm
# token and gives its writes an identity of their own. Whether that is worth a second
# secret of this reach is open for the maintainer (see docs/architecture.md).
SYNC_RIGHTS = ("manage-clients", "manage-realm")

MANAGED = "papaia.managed"
OWNER = "papaia.owner"
# On a module admin role: the sync added it to papaia-admin (or found it there). A marked
# role missing from the composite was taken out by hand and stays out (#749).
ADMIN_COMPOSITE = kcs.ADMIN_COMPOSITE
ADMIN_COMPOSITE_ADDED = kcs.ADMIN_COMPOSITE_ADDED
TOKEN_EXCHANGE = "standard.token.exchange.enabled"
MAX_EXCHANGE_SCOPES = 12
# papaia-legal-hold: the two-person deletion lock of papaia-audit (docs/audit.md); a
# person's token carries it once a sign-in client lists it in `visible_for_roles`.
PLATFORM_ROLES = ("papaia-admin", "papaia-auditor", "papaia-confirm", "papaia-legal-hold")
ADMIN_ROLE = "papaia-admin"
# Separation of duties (security 1.3): never part of the papaia-admin composite.
NOT_IN_ADMIN = ("papaia-auditor", "papaia-operator", "papaia-legal-hold",
                # Changing models is its own grant (ADR 0056).
                "agentgateway-editor")
# The one platform role a module reads from its own token (second person for approvals).
# papaia-admin is never in a module client's scope: it is a composite of every module's
# admin role and of the manager's realm-management roles; an admin gets the module's own
# admin role through it.
MODULE_PLATFORM_ROLES = ("papaia-confirm",)
OFFLINE = "offline_access"
# Keycloak's own default scopes; every client that issues tokens keeps exactly these, except
# the clients of PERSON_SCOPE_CLIENTS (PERSON_CLIENT_SCOPES).
DEFAULT_SCOPES = frozenset({"basic", "acr", "profile", "email", "roles", "web-origins"})
EFFECTS = ("r", "w", "d", "x")
# Effects that make a pairing a write pairing (security 1.4: a second person confirms it).
WRITE_EFFECTS = frozenset({"w", "d"})
CHAIN_HOLDER = "papaia-data"
# The client attribute that names the chain holder positively in `data-chain`; set on
# CHAIN_HOLDER alone (security 1.5 no. 2).
CHAIN_HOLDER_MARK = "papaia.chain-holder"
# Data's own interface: signs persons in, exchanges only its own session token, in one hop.
DATA_UI = "papaia-data-ui"
# The clients whose tokens the chain holder may exchange further. First delivery: only
# Studio (Studio -> Data -> connection); the assistant and Flow are no origins, and any
# extension comes with its own acceptance. A Data client is never an origin.
CHAIN_ORIGINS = ("papaia-studio-gateway",)
_MAX_ORIGINS = 8
IDENTITIES = ("person", "service")
# Audiences that admit persons only, whatever a manifest says: Data and the knowledge map;
# every module API for Me (`kind: me`) as well.
PERSON_ONLY_AUDIENCES = frozenset({CHAIN_HOLDER, "mcp-knowledge-map"})
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
# The `scope` claim of a token that carries no `aud-*` scope: a session token, not one that
# was exchanged already (jwt-claim-enforcer matches the whole value).
NO_EXCHANGE_SCOPE = "^(?!(.* )?aud-).*$"
# Takes claims from the caller's request; never on a client or scope a managed client uses.
CLAIMS_PARAM_MAPPER = "oidc-claims-param-token-mapper"

# Client policies and profiles the sync owns (identified by name).
PAIR_POLICY_PREFIX = "papaia-one-aud-"
PERSON_POLICY_PREFIX = "papaia-person-"
# The person policies' mode: a condition that abstains counts as not met (`_client_policies`).
PERSON_POLICY_MODE = "STRICT"
CHAIN_POLICIES = ("data-chain", "data-self", "data-handover")
REJECT_PROFILE = "papaia-reject"
PERSON_PROFILE = "papaia-person-subject"
MANAGED_PROFILES = frozenset({REJECT_PROFILE, PERSON_PROFILE, *CHAIN_POLICIES, chat_relay.POLICY})

# The Paperless gate passes the identity header only for names on this list (security
# 4.5 (f)); the realm sync writes it, the gate mounts its directory read-only.
PAPERLESS_AUDIENCE = "mcp-paperless"
PAPERLESS_USERS_FORMAT = "papaia.paperless-users/1"
PAPERLESS_USERS_REF = "security/paperless-gate/users.json"
USER_PAGE = 100
# A name the gate compares with a header value: no space, comma, control character or
# other separator, at most 255 characters (Keycloak's own limit).
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,254}$")

# Flow's console (security 1.2, 1.4 "Aufgabenquellen"): it signs persons in with a signed
# assertion (private_key_jwt, RFC 7523; the key pair is Flow's, Keycloak holds the public
# key Flow registers), its default scopes are the shared person scope and Keycloak's
# `roles`, `aud-flow` is an optional scope it asks for at sign-in, and it exchanges its own
# tokens only for the task sources Data and Studio and for `prefs`, where its frame keeps
# the person's language and appearance. It is never an audience (an exchange client).
# Clients that authenticate with a signed JWT (RFC 7523, `private_key_jwt`): Data's own
# interface and Flow's console.
PRIVATE_KEY_JWT = frozenset({DATA_UI, "flow-console"})
PERSON_SCOPE = "papaia-person"
PERSON_SCOPE_CLIENTS = frozenset({"flow-console"})
# Their default scopes: the shared person claims and Keycloak's `roles` scope. Flow's console
# reads module roles from `realm_access`, which only `roles` writes; its client roles and its
# audience resolve mapper add nothing, because no client role reaches a managed client's
# token scope.
PERSON_CLIENT_SCOPES = frozenset({PERSON_SCOPE, "roles"})
# Modules name the person of a token by `person_id`, the Keycloak user id (ADR 0069 of Flow;
# Flow answers 403 without it). A standard token exchange maps the claims of the exchanging
# client, its own mappers and default scopes, not those of the subject token: a token
# exchanged for a module audience carries `person_id` only if the client that exchanges
# maps it. So every managed client that issues tokens for persons (a sign-in, public or
# exchange-only client) carries this one client mapper; the clients of PERSON_SCOPE_CLIENTS
# get the claim from `papaia-person`. Not a further default scope: `papaia-person` would
# add `roles` and `groups` to every person token, and a scope of its own needs a name the
# naming register holds. Access token and introspection only. No other managed client
# carries a mapper that writes the claim: bearer-only clients issue no token, and a
# service account's token would name the account's own user, so it would carry
# `person_id` and `client_id` and be refused as both person and service. The chat's client
# is one of the realm template, which carries this same mapper: the chat sends its own
# token to Flow's tool server (Fidonis/papaia#1075).
PERSON_ID_CLAIM = "person_id"
PERSON_ID_MAPPER = {
    "name": PERSON_ID_CLAIM,
    "protocol": "openid-connect",
    "protocolMapper": "oidc-usermodel-property-mapper",
    "config": {
        "user.attribute": "id",
        "claim.name": PERSON_ID_CLAIM,
        "jsonType.label": "String",
        "access.token.claim": "true",
        "introspection.token.claim": "true",
        "id.token.claim": "false",
        "userinfo.token.claim": "false",
    },
}
# The assistant's API signs persons in itself and is its own audience: its session check
# accepts only a token whose `aud` is `assist-api`, so `aud-assist-api` is an optional
# scope it asks for at sign-in, like `aud-flow` at Flow's console. It exchanges no token,
# so this is its only `aud-*` scope and no pair policy applies to it.
# The command line of Flow (`flow-cli`, public, device flow) calls the same API as the
# console and exchanges no token either, so `aud-flow` is its only one (Fidonis/papaia#1134).
SIGN_IN_AUDIENCES = {
    "flow-console": ("flow",),
    "flow-cli": ("flow",),
    "assist-api": ("assist-api",),
}
# A server that runs the kit's check chain takes a person's module roles only from the flat
# claim `roles` (papaia-kit contract/authz.md, step 6), and its tokens come from clients
# without the shared person scope: a sign-in client asking for its `aud-*` scope, or a
# module client (`papaia-me`, the workplace) exchanging for it. So every exchange scope also
# carries the `roles` mapper of the shared person claims (`_exchange_mappers`). It shows only
# the realm roles of the token scope, the ones `realm_access` already names, and the scope
# still maps no role but its pairing roles: no token gets a role it would not have had.
EXCHANGE_LIMITS = {"flow-console": ("papaia-data", "papaia-studio", "papaia-prefs")}
# A tool server that reads a person's preferences with the token it receives (ADR 0046,
# register property `prefs_reader`). It stays an audience, and its client exchanges that
# token for one of `prefs` and nothing else. It has one pairing, with `prefs`, effect r.
# The client is set up that way (kind PREFS_READER) only while the pairing is confirmed,
# both sides are installed and the add-on's public key is there; else it stays bearer-only.
PREFS_AUDIENCE = "papaia-prefs"
PREFS_READER_EFFECTS = ("r",)
PREFS_READER = "prefs-reader"
PREFS_READER_MARK = "papaia.prefs-reader"
# Names the one client its policy `prefs-read-<client>` applies to.
PREFS_READ_CLIENT_MARK = "papaia.prefs-read-client"
PREFS_READ_POLICY_PREFIX = "prefs-read-"
# A claim pattern that matches no token: no caller of the tool server is known.
NO_CLIENT = "(?!)"
# Studio decides by the person's groups which apps a person may see and, where the level of
# qualification is a group `papaia-studio-q<level>`, which reviews a person may do. Mein
# Bereich and the workplace read its task and app lists, and the workplace calls its builder
# server, with tokens they exchange, and neither client maps groups (Fidonis/papaia#965). So
# the scopes of these two audiences also carry a `groups` mapper (`_exchange_groups_mapper`:
# full paths, as Flow's console names them). A token for any other audience gets no group
# from its scope. The level of qualification arrives as a group; the attribute `ty_qual` is
# not mapped. The search server of the profile `rag` (`mcp-qdrant`) checks a person's rights
# on collections against the grants of the person's groups (`group:/<path>`) and the
# `acl_groups` of the documents, both full paths, and reads the groups from the same claim;
# Me, the workplace, Flow's engine and the manager (platform pair below) reach it with
# exchanged tokens (Fidonis/papaia#992). The chat names the server through a mapper of its
# own client and gets no group. Without the claim the server counts no group: nothing is
# shown to the wrong person, but a group's grant has no effect.
GROUP_AUDIENCES = frozenset({"papaia-studio", "papaia-studio-builder-mcp", "mcp-qdrant"})
# Audiences only named clients may exchange for, with fixed effects (security 1.4): the
# people lookup of the core is reached by the assistant's gate and, for the group members
# of a share notice, by Studio's gateway, effect x; the service binds each to its route.
AUDIENCE_LIMITS = {
    "papaia-people": (("assist-gate", "papaia-studio-gateway"), ("x",)),
    "papaia-audit": (("papaia-manager",), ("r",)),
}
# Pairings with fixed effects (security 1.4): Mein Bereich lists a person's accounts,
# mandates and uses at the connection registry and ends a mandate (lib/me_connect.py).
# The pair holds exactly these effects: the registry does not limit the operations of a
# person client, so the exchanged token is the same whatever the letters say, and a pairing
# that ends mandates is a write pairing (approved as approvals.four_eyes says).
#
# Mein Bereich keeps a person's own documents in the search server's personal collection
# (qdrant-mcp-rbac 0.7.0, Fidonis/papaia-me#100): it lists, searches and exports them (r),
# adds one (w) and deletes one (d). The server does not limit the operations of a client
# either, so the pair holds exactly r, w and d, a write pairing that a second person
# approves while approvals.four_eyes is on. It takes effect once a bill of materials ships it.
#
# The manager lists the accounts a service owns at the connection registry (r), adds one (w)
# and deletes one (d), for persons with the role connect-admin (Fidonis/papaia#1067). Exactly
# these for the same reason.
PAIRING_EFFECTS = {
    ("papaia-me", "papaia-connect"): ("r", "d"),
    ("papaia-me", "mcp-qdrant"): ("r", "w", "d"),
    ("papaia-manager", "papaia-connect"): ("r", "w", "d"),
}
# Audiences the realm sync pairs itself (lib/audit_report_account.py for the manager,
# lib/me_area.py for Mein Bereich): `pairings.yaml` cannot name them, and their pairing is
# asked for and confirmed by `platform`.
PLATFORM_AUDIENCES = frozenset({"papaia-audit"})
# Exchange rights the realm sync sets itself on top of that, for an audience `pairings.yaml`
# may still name: the manager reads the signed-in account's own preferences at `prefs`
# (lib/me_area.py). Only the pair is a platform pairing; a further effect of the same pair
# (a write) stays an ordinary pairing that waits for a second person.
# The manager also searches the RAG search server with the signed-in person's token while
# the profile rag is on (lib/rag_manager_access.py).
# Mein Bereich and the manager reach papaia-memory with the person's token while the profile
# memory is on (lib/memory_profile.py); the service checks person, membership and role. The
# workplace hands its exchanged token to the model gateway, which asks the memory with it.
PLATFORM_PAIRS = frozenset({
    ("papaia-manager", "papaia-prefs"), ("papaia-manager", "mcp-qdrant"),
    ("papaia-me", "papaia-memory"), ("papaia-manager", "papaia-memory"),
    ("papaia-work", "papaia-memory"),
})
PLATFORM_PERSON = "platform"

# Delegation (offline sessions) is held at exactly one client per purpose family.
HOLDERS = {"flow": ("papaia-flow", "flow-engine"), "assist": ("papaia-assist", "assist-gate")}
HOLDER_CLIENTS = frozenset(client for _, client in HOLDERS.values())
PURPOSES = frozenset({"flow.run", "assist.event", "assist.room-check", "assist.tools"})
# Bounds of a manifest's `delegation.max_idle_days` / `max_age_days` (exposes.v1 1.2.0):
# what a module is built for. The lifetime in effect is the installation setting
# (delegation_lifetime), never these values.
MAX_IDLE_DAYS, MAX_AGE_DAYS = 365, 365

# How each client signs in (security 1.2); the register gives name, owner and exchange
# right. A registered audience is a bearer-only resource server unless it signs persons
# in itself; the chain holder signs nobody in; the Flow CLI is the only public client.
_SIGN_IN_AUDIENCES = frozenset({"assist-api", "papaia-studio-builder-mcp"})
# The core chat relay (ADR 0029) exchanges the chat token and signs nobody in either.
_NO_SIGN_IN = frozenset({CHAIN_HOLDER, chat_relay.RELAY})
_PUBLIC = frozenset({"flow-cli"})

_FLAGS = {
    "bearer": {"bearerOnly": True, "publicClient": False, "standardFlowEnabled": False},
    "confidential": {"bearerOnly": False, "publicClient": False, "standardFlowEnabled": True},
    "exchange-only": {"bearerOnly": False, "publicClient": False, "standardFlowEnabled": False},
    "public": {"bearerOnly": False, "publicClient": True, "standardFlowEnabled": True},
    # A preferences reader (ADR 0046): it signs in only for its one token exchange.
    PREFS_READER: {"bearerOnly": False, "publicClient": False, "standardFlowEnabled": False},
    # A declared service account: client_credentials with private_key_jwt, nothing else.
    "service-account": {"bearerOnly": False, "publicClient": False, "standardFlowEnabled": False},
}
# Sign-in grants that are switched by a client attribute, not by a switch.
_NO_DEVICE_OR_CIBA = {
    "oauth2.device.authorization.grant.enabled": "false",
    "oidc.ciba.grant.enabled": "false",
}
_COMMON_FLAGS = {
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "serviceAccountsEnabled": False,
    "fullScopeAllowed": False,
}

_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_PLACEHOLDER_RE = re.compile(r"^\$\{([A-Z][A-Z0-9_]{0,63})\}$")
_SUBJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@|+-]{0,254}$")
_MAX_PAIRINGS = 1000
_MAX_FILE_BYTES = 1 << 20
_HOST_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Seconds a run waits for another papaia-ctl run that holds the audit counter.
LOCK_TIMEOUT = 120.0

_ROLE_KEYS = frozenset({"name", "title", "description"})
_DELEGATION_KEYS = frozenset({"purposes", "max_idle_days", "max_age_days"})
_ACCOUNT_KEYS = frozenset(
    {
        "id",
        "purpose",
        "owner_sub",
        "deputy_sub",
        "roles",
        "audiences",
        "effects",
        "realm_management_roles",
        "credential",
    }
)
_ACCOUNT_REQUIRED = _ACCOUNT_KEYS - {"roles", "realm_management_roles"}

# Declared service accounts (security 1.9): one client per account, kind attribute below.
KIND = "papaia.kind"
# On a client the sync switched off because its add-on is withheld (lib/provenance.py); the
# sync switches it on again, and takes the mark off, once the add-on carries its name.
WITHHELD = "papaia.withheld"
SERVICE_ACCOUNT = "service-account"
ACCOUNT_EFFECTS = ("read", "write", "send", "delete", "check")
# The effect of a declared operation -> the letter a client is released for at the server
# (the kit's allow list knows read, write, delete and check; an operation that sends cannot
# be released through a pairing or a service grant).
OPERATION_LETTERS = {"read": "r", "write": "w", "delete": "d", "check": "x"}
MAX_ACCOUNT_AUDIENCES = 12
MAX_ACCOUNT_ROLES = 20
# The one person-only audience a declared account may reach: papaia-people lists it the persons
# of its module (Fidonis/papaia#792), and only after the operator confirmed the module
# (lib/people_members.py). The attribute takes such an account, and no other, out of the
# refusal of client_credentials for the audience.
MEMBERS_AUDIENCE = "papaia-people"
MEMBERS_ATTRIBUTE = "papaia.people_members"
# The tool server of the knowledge base admits persons only, too, with one declared account
# per audience beside them, for reads only (Fidonis/papaia#1000): the identity of workflows
# that read documents. It holds the audience only while its declared effects are `read`, it
# declares no role, and the server of the core profile `rag` serves the audience; the
# attribute takes it, and no other client, out of the refusal of client_credentials. That
# server limits it to reads again (lib/addon_azp.py) and checks its grant per collection.
# The servers of the add-ons have no client effects and take no grant for one account, so
# the audience of one of them stays closed to it.
READ_ONLY_ACCOUNTS = {"mcp-qdrant": "svc-flow-knowledge"}
READ_ONLY_ATTRIBUTE = "papaia.read_only_account"
# `module_members.fields` of the add-on's manifest: what such a list carries per person in
# addition to `sub`, `active` and `roles`, which every list carries.
MEMBERS_KEY = "module_members"
MEMBER_FIELDS = ("user_name", "display_name", "mail", "groups")
# Days between key rotations the core asks for; `service-account list` marks an account
# whose key is older as due.
ROTATION_DAYS = 90
ROTATED_AT = "papaia.key_rotated_at"
# A service account gets `sub` (basic) and its realm roles (roles); Keycloak adds its own
# `service_account` scope to every service-account client and puts it back when removed.
ACCOUNT_DEFAULT_SCOPES = frozenset({"basic", "roles", "service_account"})
# The Paperless MCP server names the caller by preferred_username, which only the
# `profile` scope carries; for a service account Keycloak sets it to
# service-account-<client id>, the name the Paperless gate admits (#619). The search server
# tells a service account from a person in its audit rows by the same prefix. Only an
# account with an installed audience of these two gets it.
ACCOUNT_NAME_SCOPE = "profile"
ACCOUNT_NAME_AUDIENCES = frozenset({PAPERLESS_AUDIENCE, *READ_ONLY_ACCOUNTS})
# Last use of an account is Keycloak's CLIENT_LOGIN event (a client_credentials grant).
# Kept 180 days, two rotation intervals, when the realm stores no events yet.
# The audit event of a client key change. The kit's papaia.audit/1 schema (1.1.0) has no
# `client_key_rotated` yet, and papaia-audit refuses an unknown event, so the rows carry
# `config_changed` with the operations `set_client_key` and `rotate_client_key`.
KEY_EVENT = "config_changed"
LOGIN_EVENT = "CLIENT_LOGIN"
EVENTS_EXPIRATION = 180 * 24 * 3600
_ACCOUNT_ID_RE = re.compile(r"^svc-[a-z][a-z0-9]*-[a-z0-9]+(-[a-z0-9]+)*$")
# Plain text as the kit's exposes schema defines it: no control, zero-width or
# direction-changing characters, no markup, no links.
_PLAIN_TEXT_RE = re.compile(
    "[^\\x00-\\x1f\\x7f<>\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\ufeff]*"
)
_LINK_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://|[Ww]{3}\.|javascript:|\]\(", re.IGNORECASE)
_ACCOUNT_FLAGS = {"serviceAccountsEnabled": True, "clientAuthenticatorType": "client-jwt"}
_ACCOUNT_ATTRIBUTES = {
    KIND: SERVICE_ACCOUNT,
    "use.jwks.string": "true",
    "use.jwks.url": "false",
    "token.endpoint.auth.signing.alg": sak.ALGORITHM,
}


class RealmSyncError(Exception):
    """A declaration or the pairings file is not acceptable; nothing was changed."""


# ─────────────────────────────────────────────────────────────────────────
# naming register
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Name:
    name: str
    kind: str
    owner: str
    token_exchange: bool = False
    test_profile_only: bool = False
    # The modules that may declare the entry (Fidonis/papaia-kit#75). The owner is the
    # accountable repository; for a component repository (`paperless-mcp-rbac`) that is
    # not the name of the add-on module that declares the entry (`paperless`,
    # `paperless-connect`). Empty: only the module named like the owner, as before.
    modules: tuple[str, ...] = ()
    # A resource client `mcp-<system>` that exchanges the token it receives for one of
    # `prefs` (ADR 0046). It is no exchange client: it stays an audience.
    prefs_reader: bool = False

    @property
    def declarers(self) -> tuple[str, ...]:
        """The module names that may declare the entry."""
        return self.modules or (self.owner,)

    def declared_by(self, module: str) -> bool:
        return module in self.declarers

    def refusal(self) -> str:
        """Why another module may not declare the entry, naming the allowed ones."""
        text = f"belongs to {self.owner}"
        if self.declarers != (self.owner,):
            text += f" and may be declared only by {', '.join(self.declarers)}"
        return text


def _register_entry(row: dict) -> Name:
    """One entry of the register snapshot; `modules` is a list of module names."""
    modules = row.get("modules", ())
    if not isinstance(modules, (list, tuple)) or not all(
        isinstance(m, str) and _NAME_RE.match(m) for m in modules
    ):
        raise RealmSyncError(
            f"naming register: entry {row.get('name')!r}: modules must be a list of module names"
        )
    return Name(**{**row, "modules": tuple(modules)})


class Register:
    def __init__(self, data: dict) -> None:
        if data.get("format") != REGISTER_FORMAT:
            raise RealmSyncError(f"naming register: format is not {REGISTER_FORMAT}")
        entries = [_register_entry(e) for e in data["entries"]]
        self._by_kind: dict[str, dict[str, Name]] = {}
        for entry in entries:
            self._by_kind.setdefault(entry.kind, {})[entry.name] = entry
        self.clients = self._by_kind.get("client", {})
        self.roles = self._by_kind.get("role", {})
        self.service_accounts = self._by_kind.get("service-account", {})
        self.audiences = set(self._by_kind.get("audience", {}))
        for entry in entries:
            if entry.prefs_reader is not False and not (
                entry.prefs_reader is True
                and entry.kind == "client"
                and entry.name.startswith("mcp-")
                and entry.name in self.audiences
                and not entry.token_exchange
            ):
                raise RealmSyncError(
                    f"naming register: entry {entry.name!r}: only the resource client "
                    "mcp-<system> of an audience, without token exchange, may be a prefs_reader"
                )
        self.owners = {e.owner for e in entries}
        # Every module that may declare some entry (an owner, or one the entry names).
        self.declarers = {m for e in entries for m in e.declarers}
        self._removed = {r["name"]: r for r in data["removed"]}
        # The installation layer (ADR 0049), added by `with_installation`: the confirmed
        # names of installed add-ons, (name, kind) -> entry. Empty without one.
        self.installed: dict[tuple[str, str], name_layers.InstalledName] = {}
        # There is an installation register: a recorded pairing may name the audience of an
        # add-on that is gone (`dormant_audience`).
        self.layered = False
        # Why the installation layer could not be read (`reading_register`).
        self.degraded: str | None = None

    def with_installation(self, installation: name_layers.InstallationRegister) -> Register:
        """A register that also holds the confirmed names of `installation`; this one stays
        as it is. The platform layer wins over a name it holds itself. An installed name may
        be declared by its module alone, and an installed audience gets a bearer-only client
        without token exchange."""
        merged = copy.copy(self)
        by_kind = {kind: dict(names) for kind, names in self._by_kind.items()}
        installed: dict[tuple[str, str], name_layers.InstalledName] = {}
        for row in installation.entries:
            known = by_kind.setdefault(row.kind, {})
            if row.name in known:
                continue
            known[row.name] = Name(row.name, row.kind, row.owner, modules=(row.owner,))
            installed[(row.name, row.kind)] = row
            if row.kind == "audience":
                by_kind.setdefault("client", {}).setdefault(
                    row.name, Name(row.name, "client", row.owner, modules=(row.owner,))
                )
        merged._by_kind = by_kind
        merged.installed = installed
        merged.layered = True
        merged.clients = by_kind.setdefault("client", {})
        merged.roles = by_kind.setdefault("role", {})
        merged.service_accounts = by_kind.setdefault("service-account", {})
        merged.audiences = set(by_kind.setdefault("audience", {}))
        owners = {row.owner for row in installed.values()}
        merged.owners = self.owners | owners
        merged.declarers = self.declarers | owners
        return merged

    def is_installed(self, name: object, kind: str) -> bool:
        """Whether `name` of `kind` comes from the installation register."""
        return isinstance(name, str) and (name, kind) in self.installed

    def installed_of(self, module: str) -> list[name_layers.InstalledName]:
        return [row for row in self.installed.values() if row.owner == module]

    def installed_modules(self) -> frozenset[str]:
        return frozenset(row.owner for row in self.installed.values())

    def platform_lists(self, name: str, kind: str) -> bool:
        """Whether the platform layer itself holds `name` of `kind`."""
        return name in self._by_kind.get(kind, {}) and (name, kind) not in self.installed

    def dormant_audience(self, name: object) -> bool:
        """`name` may be the audience of an add-on that was installed once. A recorded
        pairing that names it stays in the file and is never assigned."""
        return (
            self.layered
            and isinstance(name, str)
            and len(name) <= 60
            and name.startswith("mcp-")
            and bool(_NAME_RE.match(name))
            and name not in self._removed
            and not any(name in names for names in self._by_kind.values())
        )

    def exchange_scope(self, audience: str) -> str:
        """The client scope of `audience`: from the kit's snapshot for a registered one,
        built by the vendored kit for the audience of an installed add-on, written out for
        one of a core profile (PROFILE_EXCHANGE_SCOPES)."""
        if audience in PROFILE_EXCHANGE_SCOPES:
            return PROFILE_EXCHANGE_SCOPES[audience]
        if not self.is_installed(audience, "audience"):
            return exchange_scope(audience)
        try:
            return kit_names.installed_exchange_scope(audience)
        except (ImportError, ValueError) as exc:
            raise RealmSyncError(
                f"the exchange scope of the audience {audience!r} cannot be built: {exc}"
            ) from None

    def successor(self, name: str, kind: str | None = None) -> str | None:
        removed = self._removed.get(name)
        if removed is None or (kind and "kinds" in removed and kind not in removed["kinds"]):
            return None
        return removed["successor"]

    def audience(self, name: str) -> Name | None:
        """The register entry of the audience `name`, None when it is not registered."""
        return self._by_kind.get("audience", {}).get(name)

    def product_clients(self) -> dict[str, Name]:
        return {n: e for n, e in self.clients.items() if not e.test_profile_only}

    def exchange_clients(self) -> set[str]:
        return {n for n, e in self.clients.items() if e.token_exchange}

    def prefs_readers(self) -> frozenset[str]:
        return frozenset(n for n, e in self.clients.items() if e.prefs_reader)

    def check(self, name: object, kind: str, label: str) -> str:
        """`name` as a registered name of `kind`, or RealmSyncError naming the successor."""
        limit = 60 if kind == "audience" else 64
        if not isinstance(name, str) or not name or len(name) > limit:
            raise RealmSyncError(f"{label}: {kind} must be a name of at most {limit} characters")
        successor = self.successor(name, kind)
        if successor:
            raise RealmSyncError(f"{label}: {name!r} was removed; use {successor!r}")
        if name not in self._by_kind.get(kind, {}):
            raise RealmSyncError(f"{label}: {name!r} is not a registered {kind.replace('-', ' ')}")
        return name


# Names a core profile declares, or the core admits, that the kit's register does not list
# yet. The kit's naming rule admits them (`<module>-<role>`); they are merged into the
# snapshot when it is loaded. An entry goes once the kit lists the name
# (tests/test_connect_profile.py and tests/test_websearch_profiles.py check that). The kit
# of this release lists every name the core needs.
PROFILE_ENTRIES: tuple[dict, ...] = (
    # The sandbox: its audience and the bearer-only client of the same name.
    {"name": "mcp-sandbox", "kind": "audience", "owner": "papaia-sandbox"},
    {"name": "mcp-sandbox", "kind": "client", "owner": "papaia-sandbox"},
)
# The exchange scope of each audience of PROFILE_ENTRIES, exactly as the kit builds it
# (tests/test_websearch_profiles.py). Written out because the realm sync of a distributed
# installation runs on Keycloak's node, which has no kit to build it with.
PROFILE_EXCHANGE_SCOPES: dict[str, str] = {"mcp-sandbox": "aud-mcp-sandbox"}

# Core profiles whose declaration the realm sync reads like an add-on's: profile ->
# (the module it stands for in the naming register, the directory of its exposes.yaml).
# The module owns the roles and clients the register gives it, as an add-on would.
CORE_PROFILE_MODULES: dict[str, tuple[str, str]] = {
    "connect": ("papaia-connect", "src/infra/connect"),
    # Mein Bereich: the sign-in client papaia-me, the audience papaia-prefs, prefs-read.
    "me": ("papaia-me", "src/infra/me"),
    # Web search for persons of the workplace: the audience mcp-websearch and its client.
    "web-search-mcp": ("papaia-websearch", "src/ai/websearch"),
    # Code execution for persons of the workplace: the audience mcp-sandbox and its client.
    "sandbox": ("papaia-sandbox", "src/ai/sandbox"),
    # The workplace: the sign-in client papaia-work, work-user, work-admin and the audience
    # papaia-work-me of its module API for Mein Bereich.
    "work": ("papaia-work", "src/infra/work"),
    # The memory of persons, teams and the company: the audience papaia-memory and the role
    # memory-editor (ADR 0052).
    "memory": ("papaia-memory", "src/infra/memory"),
}


# Core profiles without a module of their own whose declaration gives the realm sync its
# roles and nothing else: profile -> the module that owns them in the naming register. A
# role of their `roles[]` is created like a module's, and one their widgets name joins the
# token scope like a module's (core_profile_roles). Their servers stay with
# core_profile_audiences and their clients and service accounts with the realm template:
# as a module of CORE_PROFILE_MODULES the profile `rag` would make the sync take over the
# template's clients `mcp-qdrant` and `mcp-qdrant-ingest`.
CORE_PROFILE_ROLE_OWNERS: dict[str, str] = {"rag": "papaia-rag"}


# Servers of core profiles whose bearer-only client the sync keeps itself, because the
# realm template has none: audience -> owning module. The manager's service routes
# (`rag.uploads`, Fidonis/papaia#881): the exchange scope's audience mapper names the
# client, so the client must exist for a token to carry the audience.
PROFILE_BEARER_CLIENTS: dict[str, str] = {"papaia-manager-api": "papaia-manager"}


# The modules of the core's profiles: those above, and those of `manager` and `rag`, which
# have no row there. No add-on takes one of these names.
CORE_PROFILE_NAMES = (
    *(name for name, _ in CORE_PROFILE_MODULES.values()),
    "papaia-manager",
    "papaia-rag",
)

# Owners in the register that are the core: the core itself and the modules of its
# profiles. Their clients' addresses come from the core's own settings (realm_hardening).
CORE_OWNERS = frozenset({"papaia", *CORE_PROFILE_NAMES})


# The add-ons that serve the audience of a tool server whose owner in the register is a
# component repository (`paperless-mcp-rbac`), for an audience whose entry names no
# `modules`: exactly these may declare it, whether or not one of them is installed. Without
# the list any add-on could declare `mcp-paperless` and receive the tokens a confirmed
# pairing exchanges for it. A core profile that serves one of them (`rag`, `knowledge-map`)
# is no add-on and is not checked here.
AUDIENCE_ADDONS: dict[str, tuple[str, ...]] = {
    "mcp-espocrm": ("espocrm",),
    "mcp-knowledge-map": ("papaia-knowledge-map",),
    "mcp-paperless": ("paperless", "paperless-connect"),
    "mcp-qdrant": ("qdrant", "qdrant-connect"),
    "mcp-qdrant-ingest": ("qdrant-ingest",),
}


def audience_claim_refusal(
    register: Register, addon: str, audience: object, modules: frozenset[str] | set[str]
) -> str | None:
    """Why the add-on `addon` may not serve `audience` in its `exposes`, None when it may.
    An audience belongs to the module the naming register lets declare it: never one the
    core owns (CORE_OWNERS: papaia-prefs, papaia-audit, papaia-people, ...), one whose
    entry names other modules, or one owned by another module (`modules`: the active
    add-ons and the components of the suite). For an owner that is a component repository
    and no module, the entry's `modules` or else AUDIENCE_ADDONS names the add-ons; with
    neither (`mcp-mssql`, `mcp-wiki`) any add-on may declare it, and an audience the
    register does not list is left to the other checks (`catalog.conflicts` refuses a
    second add-on that serves it).

    An add-on with names of its own (ADR 0049) serves no platform audience the register
    does not give it by name, installed or not."""
    if not isinstance(audience, str):
        return None
    entry = register.audience(audience)
    if (
        entry is not None
        and addon in register.installed_modules()
        and not register.is_installed(audience, "audience")
        and not entry.declared_by(addon)
    ):
        return (f"audience '{audience}' belongs to {entry.owner}; an add-on with names of "
                f"its own serves no platform audience, so not {addon}")
    if entry is None or not entry.modules:
        addons = AUDIENCE_ADDONS.get(audience)
        if addons is not None:
            if addon in addons:
                return None
            return (f"audience '{audience}' may be declared only by {', '.join(addons)}, "
                    f"not {addon}")
    if entry is None or entry.declared_by(addon):
        return None
    if entry.owner in CORE_OWNERS:
        return f"audience '{audience}' belongs to the core ({entry.owner}), not to {addon}"
    if entry.modules or entry.owner in modules:
        return f"audience '{audience}' {entry.refusal()}, not {addon}"
    return None


def load_register(path: Path = REGISTER_PATH, *, config_dir: Path | None = None) -> Register:
    """The naming register of the platform; with `config_dir`, also the confirmed names of
    the add-ons installed there (ADR 0049). RealmSyncError where that layer cannot be used."""
    data = json.loads(path.read_text(encoding="utf-8"))
    known = {(e["name"], e["kind"]) for e in data["entries"]}
    extra = [dict(e) for e in PROFILE_ENTRIES if (e["name"], e["kind"]) not in known]
    register = Register({**data, "entries": [*data["entries"], *extra]})
    return register if config_dir is None else _add_installation(register, config_dir, path)


# Exchange scopes are built only by the platform kit (PLT-12): the kit-built scope of a
# registered audience, and the kit's test of the exchange form for scopes found in the realm.
# The scope of an installed add-on's audience comes from `Register.exchange_scope`.
exchange_scope = kit_names.exchange_scope
is_exchange_scope = kit_names.has_exchange_prefix


# ─────────────────────────────────────────────────────────────────────────
# the installation layer (ADR 0049)
# ─────────────────────────────────────────────────────────────────────────

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WARNED: set[str] = set()


def _present(path: Path) -> bool:
    """Whether something stands at `path`. What cannot be looked at is an error, never a
    missing file."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise RealmSyncError(f"{path} cannot be read: {exc.strerror}") from None
    return True


def _state_document(config_dir: Path, path: Path) -> object:
    """The document of a state file that exists, read by the rules of `name_layers`."""
    try:
        raw = name_layers.read_state(config_dir, path)
        if raw is None:
            raise RealmSyncError(f"{path} cannot be read")
        return name_layers.parse_json(raw, str(path))
    except (name_layers.StateError, name_layers.InvalidRegister) as exc:
        raise RealmSyncError(str(exc)) from None
    except OSError as exc:
        raise RealmSyncError(f"{path} cannot be read: {exc.strerror}") from None


def installation_register(
    config_dir: Path, register_path: Path = REGISTER_PATH
) -> name_layers.InstallationRegister | None:
    """The confirmed names of the installed add-ons, None while there is no installation
    register. RealmSyncError for a file that cannot be used, or that is missing although
    the provenance records confirmed names."""
    from . import suite

    config_dir = Path(config_dir)
    path = name_layers.installation_register_path(config_dir)
    if not _present(path):
        _refuse_lost_names(config_dir, path, register_path)
        return None
    document = _state_document(config_dir, path)
    try:
        return name_layers.load_installation_register(
            document,
            name_layers.platform(register_path),
            name_layers.core_reserved(_REPO_ROOT),
        )
    except (name_layers.InvalidRegister, suite.SuiteError) as exc:
        raise RealmSyncError(f"{path}: {exc}") from None


def _provenance_document(config_dir: Path, path: Path) -> object:
    """The provenance for the check for a lost register. It only ever makes a command
    refuse, so a root run reads it also where it takes no state file (a linked or
    group-writable configuration directory): an installation without installed names
    behaves there as it did before."""
    try:
        return _state_document(config_dir, path)
    except RealmSyncError:
        if os.geteuid() != 0:
            raise
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(name_layers.MAX_STATE_BYTES + 1)
    except OSError as exc:
        raise RealmSyncError(f"{path} cannot be read: {exc.strerror}") from None
    return name_layers.parse_json(raw, str(path))


def _refuse_lost_names(config_dir: Path, register_file: Path, register_path: Path) -> None:
    """A register that is gone while the provenance names confirmed names outside the
    platform register: the sync would take them for undeclared and remove their objects."""
    path = name_layers.provenance_path(config_dir)
    if not _present(path):
        return
    try:
        records = name_layers.load_provenance(_provenance_document(config_dir, path))
    except name_layers.InvalidRegister as exc:
        raise RealmSyncError(f"{path}: {exc}") from None
    platform = name_layers.platform(register_path)
    lost = sorted(
        module
        for module, record in records.items()
        if record.confirmation is not None
        and any(
            not platform.lists(name, kind)
            for kind, names in (
                ("role", record.roles),
                ("service-account", record.service_accounts),
                ("audience", record.audiences),
            )
            for name in names
        )
    )
    if lost:
        raise RealmSyncError(
            f"{register_file} is missing although {path} records confirmed names of "
            f"{', '.join(lost)}; restore it from a backup of the configuration"
        )


def _add_installation(register: Register, config_dir: Path, register_path: Path) -> Register:
    installation = installation_register(config_dir, register_path)
    return register if installation is None else register.with_installation(installation)


def layered_register(config_dir: Path, path: Path | None = None) -> Register:
    """`load_register` with the installation layer of `config_dir`, for whoever changes the
    realm or releases rights: RealmSyncError where the layer cannot be used. `path` is the
    register of another core tree."""
    register = load_register() if path is None else load_register(path)
    return _add_installation(register, config_dir, path or REGISTER_PATH)


def reading_register(config_dir: Path, path: Path | None = None) -> Register:
    """`layered_register` for readers that must not stop the stack: a layer that cannot be
    used is a warning, and the platform layer alone counts, so no installed name is known
    and nothing is released for one."""
    try:
        return layered_register(config_dir, path)
    except RealmSyncError as exc:
        reason = str(exc)
    if reason not in _WARNED:
        _WARNED.add(reason)
        print(
            f"WARNING: the names of installed add-ons cannot be used: {reason}. Until this is "
            "repaired only the platform register counts, nothing is released for add-ons "
            "with names of their own and 'papaia-ctl realm sync' refuses to run.",
            file=sys.stderr,
            flush=True,
        )
    register = copy.copy(load_register() if path is None else load_register(path))
    register.layered = True
    register.degraded = reason
    return register


def _owner_value(owner: str) -> str:
    return owner.removeprefix("papaia-")


# ─────────────────────────────────────────────────────────────────────────
# pairings
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Pairing:
    client: str
    audience: str
    effects: tuple[str, ...]
    confirmed: bool
    # The host accounts (`host:<login>`) that asked for the pairing and that confirmed it
    # (security 1.4). A write pairing is confirmed only by a second person.
    requested_by: str | None = None
    confirmed_by: str | None = None
    # Realm roles of the person that may reach the audience in a token the client
    # exchanges (ADR 0040), sorted; approved with the pairing.
    roles: tuple[str, ...] = ()

    @property
    def writes(self) -> bool:
        """Effect `w` or `d`: such a pairing needs a second person (security 1.4)."""
        return any(e in WRITE_EFFECTS for e in self.effects)

    @property
    def self_approved(self) -> bool:
        """A write pairing confirmed by the host account that asked for it; it counts only
        while approvals.four_eyes is off (`honour_four_eyes`)."""
        return (
            self.confirmed
            and self.writes
            and self.requested_by is not None
            and self.requested_by == self.confirmed_by
        )


def self_approval_allowed(config_dir: Path) -> bool:
    """Whether the host account that asked for a write pairing may approve it itself: while
    approvals.four_eyes is off in effect (`catalog.four_eyes_in_effect`: the stored value,
    by default off, always on in security profile kritis; ADR 0042). A setting or profile
    that cannot be read keeps the second person."""
    from . import catalog  # it imports the render path

    try:
        env = common.parse_env_file(config_dir / ".env")
        profile = catalog.profile_name(env)
        stored = catalog.stored_four_eyes(config_dir)
    except (catalog.CatalogError, OSError):
        return False
    return catalog.four_eyes_in_effect(profile, stored) == "off"


def honour_four_eyes(
    pairings: list[Pairing], self_approval: bool
) -> tuple[list[Pairing], list[str]]:
    """The pairings that count. A self-approved write pairing waits for a second person
    again (not confirmed, so the realm sync removes its scope) unless self-approval is
    allowed (`self_approval_allowed`). Returns the pairings and one note per pairing set
    back. Readers take `counted_pairings`, which applies it."""
    kept: list[Pairing] = []
    notes: list[str] = []
    for pairing in pairings:
        if not pairing.self_approved or self_approval:
            kept.append(pairing)
            continue
        kept.append(replace(pairing, confirmed=False))
        notes.append(
            f"pairing {pairing.client} -> {pairing.audience} was approved by "
            f"{pairing.confirmed_by} alone; approvals.four_eyes is on, so it waits for a "
            "second person (papaia-ctl pairing approve)"
        )
    return kept, notes


def counted_pairings(
    config_dir: Path,
    register: Register,
    *,
    recorded: list[Pairing] | None = None,
) -> tuple[list[Pairing], list[str]]:
    """The pairings of the installation as they count, with the notes of those set back
    (`honour_four_eyes`). Every reader takes this; only the writers of the file
    (lib/pairing_approval.py and the modules that write through it) read it as recorded
    with `load_pairings`. `recorded`: the file as the caller read it (`pairing list`,
    which may run as root)."""
    pairings = (
        load_pairings(pairings_path(config_dir), register) if recorded is None else recorded
    )
    return honour_four_eyes(pairings, self_approval_allowed(config_dir))


def pairings_path(config_dir: Path) -> Path:
    return config_dir / "security" / "pairings.yaml"


def _exact_keys(value: object, keys: frozenset[str], label: str) -> dict:
    if not isinstance(value, dict):
        raise RealmSyncError(f"{label}: must be a mapping")
    unknown = sorted(str(k) for k in set(value) - keys)
    if unknown:
        raise RealmSyncError(f"{label}: unknown field {', '.join(unknown)}")
    missing = sorted(keys - set(value))
    if missing:
        raise RealmSyncError(f"{label}: missing field {', '.join(missing)}")
    return value


_PAIRING_KEYS = frozenset({"client", "audience", "effects", "state"})
_PAIRING_PERSONS = ("requested_by", "confirmed_by")
_PAIRING_OPTIONAL = (*_PAIRING_PERSONS, "roles")
# Pairing roles (ADR 0040): realm role names, also of roles created by hand for a
# server's access list. Never the platform's admin role, Keycloak's offline and default
# roles: they would widen a token beyond the person's access to the audience.
MAX_PAIRING_ROLES = 16
_PAIRING_ROLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
NEVER_PAIRING_ROLES = frozenset({ADMIN_ROLE, OFFLINE, "uma_authorization"})
# `host:<login>`: the host account that acted (pairing_approval.acting_person).
_PAIRING_PERSON_RE = re.compile(r"^host:[A-Za-z0-9._][A-Za-z0-9._@-]{0,63}$")


def _pairing_person(value: object, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _PAIRING_PERSON_RE.match(value):
        raise RealmSyncError(f"{label}: must be host:<login>")
    return value


def pairing_roles(value: object, label: str) -> tuple[str, ...]:
    """The `roles` of a pairing, sorted: distinct realm role names, at most
    MAX_PAIRING_ROLES, none of NEVER_PAIRING_ROLES or Keycloak's default roles."""
    if value is None:
        return ()
    if (
        not isinstance(value, list)
        or len(value) > MAX_PAIRING_ROLES
        or len(set(map(str, value))) != len(value)
        or not all(isinstance(r, str) and _PAIRING_ROLE_RE.match(r) for r in value)
    ):
        raise RealmSyncError(
            f"{label}: must be a list of at most {MAX_PAIRING_ROLES} distinct realm role names"
        )
    for role in value:
        if role in NEVER_PAIRING_ROLES or role.startswith("default-roles-"):
            raise RealmSyncError(f"{label}: {role} never reaches an exchanged token")
    return tuple(sorted(value))


def parse_pairings(doc: object, register: Register) -> list[Pairing]:
    doc = _exact_keys(doc, frozenset({"format", "pairings"}), "pairings.yaml")
    if doc["format"] != PAIRINGS_FORMAT:
        raise RealmSyncError(f"pairings.yaml: format must be {PAIRINGS_FORMAT}")
    rows = doc["pairings"]
    if not isinstance(rows, list) or len(rows) > _MAX_PAIRINGS:
        raise RealmSyncError(f"pairings.yaml: pairings must be a list of at most {_MAX_PAIRINGS}")
    exchange_clients = register.exchange_clients()
    pairings: list[Pairing] = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(rows):
        label = f"pairings.yaml: pairing {index + 1}"
        if not isinstance(row, dict):
            raise RealmSyncError(f"{label}: must be a mapping")
        # requested_by, confirmed_by and roles are optional; every other field is required.
        _exact_keys({k: v for k, v in row.items() if k not in _PAIRING_OPTIONAL},
                    _PAIRING_KEYS, label)
        persons = {k: _pairing_person(row.get(k), f"{label}: {k}") for k in _PAIRING_PERSONS}
        roles = pairing_roles(row.get("roles"), f"{label}: roles")
        client = register.check(row["client"], "client", label)
        entry = register.clients[client]
        if entry.test_profile_only:
            raise RealmSyncError(f"{label}: {client!r} exists only in the test profile")
        if not entry.token_exchange and not entry.prefs_reader:
            raise RealmSyncError(f"{label}: {client!r} has no token exchange")
        # A preferences reader holds exactly this one pairing (ADR 0046).
        if entry.prefs_reader and (
            row["audience"] != PREFS_AUDIENCE
            or row["effects"] != list(PREFS_READER_EFFECTS)
            or roles
        ):
            raise RealmSyncError(
                f"{label}: {client} only reads a person's preferences: audience "
                f"{PREFS_AUDIENCE}, effect r, no roles"
            )
        # The audience of an add-on that is gone must not refuse the whole file: its
        # pairing stays recorded and inactive, and `pairing revoke` removes it.
        audience = row["audience"]
        if not register.dormant_audience(audience):
            audience = register.check(audience, "audience", label)
        if audience in PLATFORM_AUDIENCES:
            raise RealmSyncError(f"{label}: {audience} is paired by the realm sync itself")
        if audience in exchange_clients and audience != CHAIN_HOLDER:
            raise RealmSyncError(f"{label}: {audience!r} exchanges tokens and is never an audience")
        limits = EXCHANGE_LIMITS.get(client)
        if limits is not None and audience not in limits:
            raise RealmSyncError(f"{label}: {client} exchanges only for {', '.join(limits)}")
        effects = row["effects"]
        if audience in AUDIENCE_LIMITS:
            allowed, fixed = AUDIENCE_LIMITS[audience]
            if client not in allowed:
                raise RealmSyncError(
                    f"{label}: only {', '.join(allowed)} exchanges for {audience}"
                )
            if effects != list(fixed):
                raise RealmSyncError(
                    f"{label}: {audience} is paired with effect {''.join(fixed)} only"
                )
        if (
            not isinstance(effects, list)
            or not effects
            or len(set(effects)) != len(effects)
            or not all(e in EFFECTS for e in effects)
        ):
            raise RealmSyncError(f"{label}: effects must be distinct letters out of {EFFECTS}")
        limited = PAIRING_EFFECTS.get((client, audience))
        # Exactly these effects, never a subset: the audience does not limit the
        # operations per client, so a narrower pairing would grant the same token while
        # skipping the second person a deleting pairing needs.
        if limited is not None and set(effects) != set(limited):
            raise RealmSyncError(
                f"{label}: {client} -> {audience} holds the effects "
                f"{''.join(limited)} only, no fewer and no more"
            )
        if row["state"] not in ("confirmed", "pending"):
            raise RealmSyncError(f"{label}: state must be confirmed or pending")
        if (client, audience) in seen:
            raise RealmSyncError(f"{label}: {client} -> {audience} is listed twice")
        seen.add((client, audience))
        pairing = Pairing(
            client, audience, tuple(effects), row["state"] == "confirmed",
            persons["requested_by"], persons["confirmed_by"], roles,
        )
        # A write pairing names who asked and who confirmed it. The same host account in
        # both is a self-approval: it counts only while approvals.four_eyes is off
        # (`counted_pairings`), else it waits for a second person again.
        if pairing.confirmed and pairing.writes and (
            pairing.requested_by is None or pairing.confirmed_by is None
        ):
            raise RealmSyncError(
                f"{label}: {client} -> {audience} writes or deletes and is confirmed without "
                "naming who asked and who confirmed it (requested_by and confirmed_by; "
                "papaia-ctl pairing approve)"
            )
        pairings.append(pairing)
    for client in sorted({p.client for p in pairings}):
        count = sum(1 for p in pairings if p.client == client and p.confirmed)
        if count > MAX_EXCHANGE_SCOPES:
            raise RealmSyncError(
                f"pairings.yaml: {client} has {count} confirmed pairings; "
                f"at most {MAX_EXCHANGE_SCOPES} exchange scopes per client"
            )
    return pairings


def _trusted(
    st: os.stat_result,
    label: object,
    grants: str = "exchange rights",
    owners: tuple[int, ...] | None = None,
) -> None:
    """pairings.yaml grants exchange rights, the Paperless name list grants the identity
    header; only the user running papaia-ctl (or root) may be able to change them, never
    group or others. `owners`: the pairing commands as root also trust the owner of the
    configuration directory (lib/pairing_approval.py); every other caller keeps the rule."""
    if owners is None:
        if st.st_uid not in (os.geteuid(), 0):
            raise RealmSyncError(
                f"{label} is owned by uid {st.st_uid}, not by the user running papaia-ctl; "
                f"it grants {grants}"
            )
    elif st.st_uid not in owners:
        raise RealmSyncError(
            f"{label} is owned by uid {st.st_uid}, neither by root nor by the owner of the "
            f"configuration directory; it grants {grants}"
        )
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise RealmSyncError(
            f"{label} is writable by group or others; it grants {grants} (chmod go-w)"
        )


_MISSING = object()


def _read_trusted_yaml(
    path: Path, *, folder: int | None, owners: tuple[int, ...] | None, grants: str
) -> object:
    """The YAML document of `path`, `_MISSING` when there is no file. The file and its directory
    must belong to the user running papaia-ctl and not be writable by anyone else; a
    symbolic link is refused. `folder`: a descriptor of the directory of `path`, which is
    then opened relative to it; `owners`: the owners trusted instead (see `_trusted`)."""
    try:
        if folder is None:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        else:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    except FileNotFoundError:
        return _MISSING
    except OSError as exc:
        raise RealmSyncError(f"{path} cannot be opened safely: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise RealmSyncError(f"{path} is not a regular file")
        _trusted(st, path, grants, owners=owners)
        _trusted(os.stat(path.parent) if folder is None else os.fstat(folder), path.parent,
                 grants, owners=owners)
        if st.st_size > _MAX_FILE_BYTES:
            raise RealmSyncError(f"{path} is larger than {_MAX_FILE_BYTES} bytes")
        raw = fh.read(_MAX_FILE_BYTES + 1)
    try:
        return yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise RealmSyncError(f"{path} is not valid YAML: {exc}") from None


def load_pairings(
    path: Path,
    register: Register,
    *,
    folder: int | None = None,
    owners: tuple[int, ...] | None = None,
) -> list[Pairing]:
    """The pairings in `path`; no file pairs nothing. The file and its directory must
    belong to the user running papaia-ctl and not be writable by anyone else; a
    symbolic link is refused. `folder`: a descriptor of the directory of `path`, which is
    then opened relative to it; `owners`: the owners trusted instead (see `_trusted`)."""
    doc = _read_trusted_yaml(path, folder=folder, owners=owners, grants="exchange rights")
    return [] if doc is _MISSING else parse_pairings(doc, register)


# ─────────────────────────────────────────────────────────────────────────
# service grants
# ─────────────────────────────────────────────────────────────────────────

SERVICE_GRANTS_FORMAT = "papaia.service-grants/1"
_MAX_SERVICE_GRANTS = 500


@dataclass(frozen=True)
class ServiceGrant:
    """The operator's confirmation that one service account reaches one audience another
    module serves for service identities (ADR 0060), with the effects it is released for.
    A write grant is confirmed like a write pairing: by a second host account, or by the
    one that asked while approvals.four_eyes is off."""

    account: str
    audience: str
    effects: tuple[str, ...]
    confirmed: bool
    requested_by: str | None = None
    confirmed_by: str | None = None
    # The operator revoked it. The row stays, so that a later request of an add-on does not
    # bring it back: only `service-grant approve` does. It grants nothing.
    revoked: bool = False
    # The add-on whose account asked for it, where one did: a revocation binds to it and the
    # audience, whatever the account is called later.
    module: str | None = None
    # The module that served the audience when the grant was confirmed: the confirmation
    # shows it, and the grant assigns nothing while another one serves the audience.
    served_by: str | None = None

    @property
    def writes(self) -> bool:
        return any(e in WRITE_EFFECTS for e in self.effects)

    @property
    def self_approved(self) -> bool:
        return (
            self.confirmed
            and self.writes
            and self.requested_by is not None
            and self.requested_by == self.confirmed_by
        )


def service_grants_path(config_dir: Path) -> Path:
    return config_dir / "security" / "service-grants.yaml"


# Audiences that steer the platform: no service account is granted them by a confirmation;
# the callers of the manager's routes are listed by the manager's own path
# (lib/addon_azp.py, OWN_FOLDERS).
CONTROL_PLANE_AUDIENCES = frozenset({"papaia-manager-api"})
# The audiences served by the core itself that a service account may be granted: the
# registry, which add-ons use for their accounts' connections, and the preference store.
# Any other audience of the core is refused, also one a later release adds with `service`;
# an audience of an installed add-on needs no entry here.
CORE_GRANTABLE_AUDIENCES = frozenset({"papaia-connect", "papaia-prefs"})
_GRANT_ACCOUNT_RE = re.compile(r"\A[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")


def grantable_audience_refusal(register: Register, audience: str) -> str | None:
    """Why no service account is granted `audience` whatever its exposes entry says, None
    when it may be: an audience that exchanges tokens, one the core pairs itself, one with a
    path of its own (the persons of papaia-people, the reading accounts, the accounts the
    Paperless gate admits) or one of persons only."""
    if audience == PAPERLESS_AUDIENCE:
        return f"{audience} admits service accounts with 'papaia-ctl paperless-gate approve'"
    if audience in register.exchange_clients():
        return f"{audience} exchanges tokens and is never an audience"
    if audience in PLATFORM_AUDIENCES or audience in READ_ONLY_ACCOUNTS:
        return f"{audience} has its own path for accounts"
    if audience == MEMBERS_AUDIENCE:
        return f"{audience} lists persons and is confirmed with 'addon members allow'"
    if audience in PERSON_ONLY_AUDIENCES:
        return f"{audience} admits persons only"
    if audience in CONTROL_PLANE_AUDIENCES:
        return f"{audience} is the control plane of the platform and is never granted"
    return None


def parse_service_grants(doc: object, register: Register) -> list[ServiceGrant]:
    label_file = "service-grants.yaml"
    doc = _exact_keys(doc, frozenset({"format", "grants"}), label_file)
    if doc["format"] != SERVICE_GRANTS_FORMAT:
        raise RealmSyncError(f"{label_file}: format must be {SERVICE_GRANTS_FORMAT}")
    rows = doc["grants"]
    if not isinstance(rows, list) or len(rows) > _MAX_SERVICE_GRANTS:
        raise RealmSyncError(
            f"{label_file}: grants must be a list of at most {_MAX_SERVICE_GRANTS}"
        )
    grants: list[ServiceGrant] = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(rows):
        label = f"{label_file}: grant {index + 1}"
        if not isinstance(row, dict):
            raise RealmSyncError(f"{label}: must be a mapping")
        optional = (*_PAIRING_PERSONS, "module", "served_by")
        _exact_keys({k: v for k, v in row.items() if k not in optional},
                    frozenset({"account", "audience", "effects", "state"}), label)
        module, served_by = row.get("module"), row.get("served_by")
        for key, value in (("module", module), ("served_by", served_by)):
            if value is not None and not (
                isinstance(value, str) and len(value) <= 64 and _GRANT_ACCOUNT_RE.match(value)
            ):
                raise RealmSyncError(f"{label}: {key} is not a module name")
        persons = {k: _pairing_person(row.get(k), f"{label}: {k}") for k in _PAIRING_PERSONS}
        # An account that is gone (its add-on was upgraded to a version without it, a
        # platform account was renamed) keeps its row inactive, as a vanished audience does;
        # `revoke` and the uninstall still remove it.
        account = row["account"]
        if account in register.service_accounts:
            if register.service_accounts[account].test_profile_only:
                raise RealmSyncError(f"{label}: {account!r} exists only in the test profile")
        elif not (
            isinstance(account, str) and len(account) <= 64 and _GRANT_ACCOUNT_RE.match(account)
        ):
            raise RealmSyncError(f"{label}: {account!r} is not a name of a service account")
        # The audience of an add-on that is gone, or one the register removed, keeps its grant
        # recorded and inactive. Whether an audience may be granted is not decided here: the
        # plan assigns nothing for one that may not, and `revoke` still reads the file.
        audience = row["audience"]
        removed = isinstance(audience, str) and audience in register._removed
        if not (removed or register.dormant_audience(audience)):
            audience = register.check(audience, "audience", label)
        effects = row["effects"]
        if (
            not isinstance(effects, list)
            or not effects
            or len(set(effects)) != len(effects)
            or not all(e in EFFECTS for e in effects)
        ):
            raise RealmSyncError(f"{label}: effects must be distinct letters out of {EFFECTS}")
        if row["state"] not in ("confirmed", "pending", "revoked"):
            raise RealmSyncError(f"{label}: state must be confirmed, pending or revoked")
        if (account, audience) in seen:
            raise RealmSyncError(f"{label}: {account} -> {audience} is listed twice")
        seen.add((account, audience))
        grant = ServiceGrant(
            account, audience, tuple(e for e in EFFECTS if e in effects),
            row["state"] == "confirmed", persons["requested_by"], persons["confirmed_by"],
            row["state"] == "revoked", module, served_by,
        )
        if grant.confirmed and grant.writes and (
            grant.requested_by is None or grant.confirmed_by is None
        ):
            raise RealmSyncError(
                f"{label}: {account} -> {audience} writes or deletes and is confirmed without "
                "naming who asked and who confirmed it (requested_by and confirmed_by)"
            )
        grants.append(grant)
    for account in sorted({g.account for g in grants}):
        if sum(1 for g in grants if g.account == account) > MAX_ACCOUNT_AUDIENCES:
            raise RealmSyncError(
                f"{label_file}: {account} has more than {MAX_ACCOUNT_AUDIENCES} grants"
            )
    return grants


def load_service_grants(
    path: Path,
    register: Register,
    *,
    folder: int | None = None,
    owners: tuple[int, ...] | None = None,
) -> list[ServiceGrant]:
    """The grants in `path`; no file grants nothing. Trusted like pairings.yaml."""
    doc = _read_trusted_yaml(path, folder=folder, owners=owners, grants="service grants")
    return [] if doc is _MISSING else parse_service_grants(doc, register)


def counted_service_grants(
    config_dir: Path, register: Register, *, recorded: list[ServiceGrant] | None = None
) -> tuple[list[ServiceGrant], list[str]]:
    """The grants of the installation as they count, with a note for each one set back: a
    write grant its requester confirmed alone waits for a second person again while
    approvals.four_eyes is on, as a write pairing does (`honour_four_eyes`)."""
    grants = (
        load_service_grants(service_grants_path(config_dir), register)
        if recorded is None else recorded
    )
    grants = [g for g in grants if not g.revoked]
    if not any(g.self_approved for g in grants) or self_approval_allowed(config_dir):
        return grants, []
    kept: list[ServiceGrant] = []
    notes: list[str] = []
    for grant in grants:
        if grant.self_approved:
            kept.append(replace(grant, confirmed=False))
            notes.append(
                f"service grant {grant.account} -> {grant.audience} was approved by "
                f"{grant.confirmed_by} alone; approvals.four_eyes is on, so it waits for a "
                "second person (papaia-ctl service-grant approve)"
            )
        else:
            kept.append(grant)
    return kept, notes


# ─────────────────────────────────────────────────────────────────────────
# module declarations
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class Module:
    name: str
    exposes: object
    install_input: dict[str, str] = field(default_factory=dict)
    # `client_keys:` of the manifest as declared (None: not declared) and the add-on's
    # configuration folder its `jwks_file` paths are relative to.
    client_keys: object = None
    folder: Path | None = None
    # `client_addresses:` of the manifest as declared (None: not declared), the host keys of
    # its `integration.nginx` list and the public URL the installation gives each of them
    # (lib/ingress.py; no entry without a host name, as with `no_proxy`).
    client_addresses: object = None
    host_keys: frozenset[str] = frozenset()
    hosts: dict[str, str] = field(default_factory=dict)
    # `decision_clients:` of the manifest as declared (None: not declared).
    decision_clients: object = None
    # `module_members:` of the manifest as declared (None: not declared).
    module_members: object = None
    # Set where the add-on is not what was confirmed (ADR 0049): why. Its manifest is not
    # read, so only its confirmed names are planned; the three below are the roles, service
    # accounts and audiences recorded at the confirmation, which the sync leaves as they are.
    changed: str | None = None
    recorded_roles: tuple[str, ...] = ()
    recorded_accounts: tuple[str, ...] = ()
    recorded_audiences: tuple[str, ...] = ()


def load_modules(
    config_dir: Path,
    repo_root: Path,
    root: dict[str, str] | None = None,
    keep: frozenset[str] = frozenset(),
) -> list[Module]:
    """The active add-ons that declare `exposes:`, `client_keys:`, `client_addresses:` or
    `decision_clients:` and that `start` starts (an add-on whose `.env` still holds
    CHANGE_ME is left out with a warning naming the keys), with their install input (the
    add-on's `.env` in the configuration directory), and the core profiles of
    CORE_PROFILE_MODULES that are on.
    `root` is the root `.env` (read from the configuration directory when not given): it
    names the host of each interface of an add-on that declares `client_addresses`.
    `keep`: add-ons that are loaded also when their manifest declares none of the four
    (those the installation register holds names of, `Register.installed_modules`).

    The module identity decides which clients a module owns, whether it may hold a
    delegation and which roles join papaia-admin. It is the deployment entry's name, and
    the manifest must carry the same `name`: an add-on installed as `foo` cannot claim to
    be `papaia-flow`."""
    from . import addon_names, provenance  # they import this module

    modules = []
    active = deployment.active_addons(deployment.load(config_dir) or {})
    for addon in active:  # before any file of an add-on is read
        name = addon.get("name")
        if not isinstance(name, str) or len(name) > 64 or not _NAME_RE.match(name):
            raise RealmSyncError(f"add-on {name!r}: not a module name")
    held = held_back(config_dir, repo_root, root)
    for addon in active:
        name = addon["name"]
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        if root is None:
            root = common.parse_env_file(config_dir / ".env")
        origin = provenance.verdict(name, addon_path, repo_root, config_dir, root)
        if origin.refused:
            # A withheld add-on gets none of what the name carries (its roles, accounts and
            # audiences), confirmed names of its own included; the rest of the realm is
            # synced without it, and its clients are switched off (`Plan.withheld`).
            print(
                f"WARNING: add-on {name} is left out of the realm sync: {origin.reason}; "
                "see 'papaia-ctl doctor addon_files'",
                file=sys.stderr,
                flush=True,
            )
            continue
        if name in held:
            print(
                f"WARNING: add-on {name} is left out of the realm sync, and its clients and "
                f"service accounts are switched off: {held[name]}; see 'papaia-ctl doctor "
                "addon_files'",
                file=sys.stderr,
                flush=True,
            )
            continue
        if (found := addon_names.unverified(config_dir, name, addon_path)) is not None:
            why, record = found
            print(
                f"WARNING: add-on {name}: {why}; its manifest is not read and only its "
                "confirmed names are planned",
                file=sys.stderr,
                flush=True,
            )
            env = common.parse_env_file(config_dir / "addons" / name / ".env")
            modules.append(
                Module(
                    name,
                    [],
                    {k: kcs._compose_value(v) for k, v in env.items()},
                    folder=config_dir / "addons" / name,
                    changed=why,
                    recorded_roles=() if record is None else record.roles,
                    recorded_accounts=() if record is None else record.service_accounts,
                    recorded_audiences=() if record is None else record.audiences,
                )
            )
            continue
        manifest, reason = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            raise RealmSyncError(f"add-on {name}: {reason}")
        if not {"exposes", "client_keys", ca.KEY, dc.KEY} & set(manifest) and name not in keep:
            continue
        unset = _unset_values(config_dir, name, manifest)
        if unset:
            # `start` leaves such an add-on down (cli_addon._refuse_placeholders); the rest
            # of the realm is synced without it.
            print(
                f"WARNING: add-on {name} is left out of the realm sync: {len(unset)} key(s) "
                f"of its .env still hold CHANGE_ME ({', '.join(unset)}); set them in "
                f"{config_dir / 'addons' / name / '.env'} and run 'papaia-ctl addon start "
                f"{name}'",
                file=sys.stderr,
                flush=True,
            )
            continue
        declared = manifest.get("name")
        if not isinstance(declared, str) or not declared:
            raise RealmSyncError(
                f"add-on {name}: the manifest declares exposes, client_keys, "
                "client_addresses or decision_clients but no name"
            )
        if len(declared) > 64 or not _NAME_RE.match(declared):
            raise RealmSyncError(
                f"add-on {name}: the manifest names {declared!r}, not a module name"
            )
        if declared != name:
            raise RealmSyncError(
                f"add-on {name}: the manifest names the module {declared!r}, "
                f"but it is installed as {name!r}"
            )
        env = common.parse_env_file(config_dir / "addons" / str(name) / ".env")
        install_input = {k: kcs._compose_value(v) for k, v in env.items()}
        hosts: dict[str, str] = {}
        if manifest.get(ca.KEY) is not None:
            from . import ingress  # it imports federation, which imports this module

            try:
                routes = ingress.addon_routes(manifest, root)
            except ingress.IngressError as exc:
                raise RealmSyncError(f"add-on {name}: client_addresses: {exc}") from None
            hosts = {route.host_key: route.public_url for route in routes}
        modules.append(
            Module(
                declared,
                manifest.get("exposes", []),
                install_input,
                client_keys=manifest.get("client_keys"),
                folder=config_dir / "addons" / str(name),
                client_addresses=manifest.get(ca.KEY),
                host_keys=ca.host_keys_of(manifest),
                hosts=hosts,
                decision_clients=manifest.get(dc.KEY),
                module_members=manifest.get(MEMBERS_KEY),
            )
        )
    return modules + core_profile_modules(config_dir, repo_root)


def _unset_values(config_dir: Path, name: str, manifest: dict) -> list[str]:
    """The keys of the add-on's `.env` that still hold CHANGE_ME once `start` filled what
    it fills itself (lib/addons.py): a value only the operator supplies, so `start` does
    not start the add-on. A REPLACE_WITH_ secret of a Keycloak client is left to the
    realm sync, which creates that client. An `.env` that cannot be read names nothing
    here; the declarations decide."""
    from . import addons  # it reaches the render path

    try:
        keys = addons.unset_placeholders(config_dir, name, manifest)
        values = common.parse_env_text(addons.materialized_env_text(config_dir, name, manifest))
    except (OSError, ValueError, yaml.YAMLError):
        return []
    return [k for k in keys if values.get(k, "").startswith("CHANGE_ME")]


def core_profile_modules(config_dir: Path, repo_root: Path) -> list[Module]:
    """The core profiles of CORE_PROFILE_MODULES that are on, each as the module of its
    `exposes.yaml`. Without the profile nothing of it is planned."""
    active = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    found = []
    for profile, (name, directory) in CORE_PROFILE_MODULES.items():
        if profile not in active:
            continue
        path = repo_root / directory / "exposes.yaml"
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise RealmSyncError(f"core profile {profile}: {path} cannot be read: {exc}") from None
        if not isinstance(doc, dict) or set(doc) != {"exposes"}:
            raise RealmSyncError(f"core profile {profile}: {path} must hold exactly exposes")
        found.append(Module(name, doc["exposes"], {}))
    return found


def core_profile_audiences(
    config_dir: Path, repo_root: Path, register: Register
) -> dict[str, frozenset[str]]:
    """The registered audiences the core serves under its active profiles without a module
    of their own, audience -> the identity kinds its entry admits: the servers of the
    platform catalog's core profiles (lib/catalog.py CORE_PROFILES), such as the tool server
    of `rag` with `mcp-qdrant`. The conflict check of `addon install` counts the same
    servers, so an audience is installed here exactly when an add-on may not serve it as
    well (Fidonis/papaia#666). Their clients come from the realm template and are not
    managed here; a server without a registered audience (the web crawler tool server) gives
    nothing. The profiles of CORE_PROFILE_MODULES are left out: they are modules."""
    from . import catalog  # it imports this module through the render path

    active = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    found: dict[str, set[str]] = {}
    for profile, directory in catalog.CORE_PROFILES.items():
        if profile in CORE_PROFILE_MODULES or profile not in active:
            continue
        path = repo_root / directory / "exposes.yaml"
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise RealmSyncError(f"core profile {profile}: {path} cannot be read: {exc}") from None
        if not isinstance(doc, dict) or set(doc) != {"exposes"} or not isinstance(
            doc["exposes"], list
        ):
            raise RealmSyncError(f"core profile {profile}: {path} must hold exactly exposes")
        for entry in doc["exposes"]:
            if not isinstance(entry, dict):
                raise RealmSyncError(f"core profile {profile}: an exposes entry must be a mapping")
            audience = entry.get("audience")
            if not isinstance(audience, str) or audience not in register.audiences:
                continue
            identity = _check_identity(entry, f"core profile {profile}, entry {entry.get('id')}")
            found.setdefault(audience, set()).update(identity or ())
    return {audience: frozenset(kinds) for audience, kinds in found.items()}


def core_profile_roles(config_dir: Path, repo_root: Path) -> list[Module]:
    """The core profiles of CORE_PROFILE_ROLE_OWNERS that are on, each as the module that
    owns its roles, with the profile's whole `exposes.yaml` (its widgets are checked against
    it). `build_plan(profile_roles=...)` reads only their roles and the roles their widgets
    name. Without the profile nothing of it is planned."""
    from . import catalog  # it imports this module through the render path

    active = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    found = []
    for profile, owner in CORE_PROFILE_ROLE_OWNERS.items():
        if profile not in active:
            continue
        path = repo_root / catalog.CORE_PROFILES[profile] / "exposes.yaml"
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise RealmSyncError(f"core profile {profile}: {path} cannot be read: {exc}") from None
        if (
            not isinstance(doc, dict)
            or set(doc) != {"exposes"}
            or not isinstance(doc["exposes"], list)
        ):
            raise RealmSyncError(f"core profile {profile}: {path} must hold exactly exposes")
        found.append(Module(owner, doc["exposes"], {}))
    return found


@dataclass
class ClientSpec:
    client_id: str
    owner: str
    kind: str
    token_exchange: bool
    optional_scopes: set[str] = field(default_factory=set)
    default_scopes: set[str] = field(default_factory=set)
    role_scope: set[str] = field(default_factory=set)
    # Recorded facts of a service account (owner, deputy, purpose, effects, rotation).
    record: dict[str, str] = field(default_factory=dict)
    # Keycloak's client authenticator, where the sync fixes it ("client-jwt" for
    # private_key_jwt); None leaves the one Keycloak gives the client.
    authenticator: str | None = None
    # Declared in client_keys[]: the key file (for messages), the public keys Keycloak
    # must hold (empty when there is no usable file), whether there is none (`key_missing`)
    # and whether that is because the file is refused (`key_refused`).
    key_file: str | None = None
    jwks: list[dict] = field(default_factory=list)
    key_missing: bool = False
    key_refused: bool = False
    # Issues tokens for persons and maps `person_id` itself (PERSON_ID_MAPPER).
    person_id: bool = False

    @property
    def service_account(self) -> bool:
        return self.kind == SERVICE_ACCOUNT

    def representation(self) -> dict:
        # PKCE S256 on every managed client, also on those without a sign-in flow: the
        # client policy refuses any update of a managed client without it.
        attributes = {
            MANAGED: "true",
            OWNER: _owner_value(self.owner),
            TOKEN_EXCHANGE: "true" if self.token_exchange else "false",
            rh.PKCE: "S256",
        }
        if self.kind == "public":
            attributes["oauth2.device.authorization.grant.enabled"] = "true"
        if self.service_account:
            attributes.update(_ACCOUNT_ATTRIBUTES, **self.record)
        if self.client_id == CHAIN_HOLDER:
            attributes[CHAIN_HOLDER_MARK] = "true"
        if self.client_id == chat_relay.RELAY:
            attributes[chat_relay.MARK] = "true"
            attributes.update(chat_relay.NO_REFRESH)
        if self.kind == PREFS_READER:
            attributes[PREFS_READER_MARK] = "true"
            attributes[PREFS_READ_CLIENT_MARK] = self.client_id
            attributes.update(chat_relay.NO_REFRESH, **_NO_DEVICE_OR_CIBA)
        if self.key_file is not None:
            attributes.update({"use.jwks.string": "true", "use.jwks.url": "false"})
        rep = {
            "clientId": self.client_id,
            "protocol": "openid-connect",
            **_FLAGS[self.kind],
            **_COMMON_FLAGS,
            **(_ACCOUNT_FLAGS if self.service_account else {}),
            "attributes": attributes,
        }
        if self.kind == PREFS_READER:
            rep.update({"redirectUris": [], "webOrigins": []})
        authenticator = self.authenticator or (
            "client-jwt" if self.client_id in PRIVATE_KEY_JWT else None
        )
        if authenticator:
            rep["clientAuthenticatorType"] = authenticator
        return rep


def declared_names(module: Module) -> set[tuple[str, str]]:
    """The roles, service accounts and audiences the manifest of `module` declares, as
    (name, kind). Reads what is there and refuses nothing."""
    found: set[tuple[str, str]] = set()

    def items(value: object) -> list[dict]:
        return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []

    def add(name: object, kind: str) -> None:
        if isinstance(name, str) and name:
            found.add((name, kind))

    for entry in items(module.exposes):
        add(entry.get("audience"), "audience")
        for role in items(entry.get("roles")):
            add(role.get("name"), "role")
        for account in items(entry.get("service_accounts")):
            add(account.get("id"), "service-account")
    return found


def _drift(register: Register, module: Module) -> list[str]:
    """How the manifest of an add-on differs from its confirmed names, empty where it
    does not. Names of the platform layer need no confirmation."""
    confirmed = {(row.name, row.kind) for row in register.installed_of(module.name)}
    declared = {
        (name, kind)
        for name, kind in declared_names(module)
        if not register.platform_lists(name, kind)
    }
    return [
        f"{what} {kind.replace('-', ' ')} {name!r}"
        for what, names in (("unconfirmed", declared - confirmed), ("lost", confirmed - declared))
        for name, kind in sorted(names)
    ]


def _declared_identity(entries: list[dict], audience: str) -> list[str]:
    """The identity kinds the manifest still gives a confirmed audience; empty where it
    says nothing usable, which plans no new right and no new restriction for it."""
    found: set[str] = set()
    for entry in entries:
        if entry.get("audience") == audience:
            with contextlib.suppress(RealmSyncError):
                found.update(_check_identity(entry, audience) or ())
    return sorted(found)


def _widget_roles(module: Module) -> set[str]:
    """The roles named by the widgets of `module` that pass the widget rules
    (exposes.widget_faults). A section the catalog refuses, or a widget with a fault,
    names none; whether a profile holds the widgets back does not matter here. Never
    raises: the sync does not fail over a widget."""
    try:
        exposes.check(module.exposes, module.name)
    except exposes.ExposesError:
        return set()
    assert isinstance(module.exposes, list)  # the check says so
    faults = exposes.widget_faults(module.exposes)
    return {
        role
        for index, entry in enumerate(module.exposes)
        for number, widget in enumerate(entry.get("widgets") or ())
        if (index, number) not in faults
        for role in widget["visible_for_roles"]
    }


def _confirmed_only(register: Register, module: Module) -> Module:
    """`module` as far as it is confirmed: its confirmed roles and audiences and, of the
    manifest, only who may use those. Nothing else the manifest declares counts."""
    rows = register.installed_of(module.name)
    roles = sorted(r.name for r in rows if r.kind == "role")
    audiences = sorted(r.name for r in rows if r.kind == "audience")
    declared = [e for e in module.exposes if isinstance(e, dict)] if isinstance(
        module.exposes, list
    ) else []
    visible: set[str] = _widget_roles(module) & set(roles)
    for entry in declared:
        surfaces = entry.get("ui")
        for surface in surfaces if isinstance(surfaces, list) else []:
            wanted = surface.get("visible_for_roles") if isinstance(surface, dict) else None
            if isinstance(wanted, list):
                visible |= {r for r in wanted if isinstance(r, str)} & set(roles)
    entries = []
    for audience in audiences:
        entry: dict = {"id": audience, "audience": audience}
        if identity := _declared_identity(declared, audience):
            entry["identity"] = identity
        entries.append(entry)
    entries = entries or [{}]
    entries[0] = {**entries[0], "roles": [{"name": r} for r in roles]}
    if visible:
        entries[0]["ui"] = [{"visible_for_roles": sorted(visible)}]
    return Module(module.name, entries, module.install_input, folder=module.folder)


def confirmed_modules(
    register: Register, modules: list[Module]
) -> tuple[list[Module], dict[str, list[str]]]:
    """(modules, drifted): `modules` as the realm may be planned from them. An installed
    add-on whose declarations no longer match its confirmed names is planned from those
    names alone (ADR 0049); `drifted` says for each how it differs."""
    installed = register.installed_modules()
    planned, drifted = [], {}
    for module in modules:
        if module.changed:
            difference = ["changed since it was confirmed"]
        else:
            difference = _drift(register, module) if module.name in installed else []
        if difference:
            drifted[module.name] = difference
            module = _confirmed_only(register, module)
        planned.append(module)
    return planned, drifted


@dataclass
class Plan:
    clients: dict[str, ClientSpec]
    roles: dict[str, str]
    admin_members: set[str]
    exchange_scopes: dict[str, str]
    notes: list[str]
    # Roles whose holders are on the Paperless name list; None: no module serves
    # mcp-paperless, so there is no list.
    paperless_roles: frozenset[str] | None = None
    # realm-level client policies and profiles the sync owns, by name
    policies: dict[str, dict] = field(default_factory=dict)
    profiles: dict[str, dict] = field(default_factory=dict)
    # exchange clients that are never an audience: no scope aud-<name>, no mapper to them
    never_audiences: set[str] = field(default_factory=set)
    # Registered service accounts named outside svc-<module>-<purpose> (flow-directory,
    # flow-control): a module's own setup creates them and they cannot be declared in
    # service_accounts[] yet, so the sync names them and leaves them alone.
    legacy_accounts: frozenset[str] = frozenset()
    # The confirmed accounts that may list the persons of their module at papaia-people:
    # account -> {"module", "roles"}.
    people_members: dict[str, dict] = field(default_factory=dict)
    # Realm settings, client hardening and client policy (realm_hardening); `sync` sets
    # it from the security profile and the configured hosts.
    hardening: rh.Hardening = field(default_factory=rh.Hardening)
    # the shared person scope is a default scope of a planned client
    person_scope: bool = False
    # `papaia.owner` values of modules `addon uninstall` removed and nobody installed again
    # (lib/uninstall_journal.py): their managed clients are deleted, not left in place.
    uninstalled: frozenset[str] = frozenset()
    # `papaia.owner` values of the installed add-ons that are withheld (lib/provenance.py) or
    # left out for what they declare (`held_back`), and the registered legacy accounts only
    # they may use: their clients are switched off, with every key and assignment kept, and
    # on again once neither holds any more.
    withheld: frozenset[str] = frozenset()
    withheld_accounts: frozenset[str] = frozenset()
    # `papaia.owner` values of the installed add-ons that carry their name.
    standing: frozenset[str] = frozenset()
    # Platform pairings whose client is still a client of the realm template (the
    # manager): the `aud-*` scopes it keeps as optional scopes, with token exchange on.
    template_scopes: dict[str, set[str]] = field(default_factory=dict)
    # The sign-in addresses add-ons declare for their clients (`client_addresses`),
    # applied as the clients' configured hosts by the hardening step.
    client_addresses: dict[str, rh.ClientUris] = field(default_factory=dict)
    # The scopes for deciding the approvals of an add-on (`decision_clients`).
    decision_scopes: frozenset[str] = frozenset()
    # Clients of the core that exist only while something needs them and are deleted
    # otherwise: the chat relay without a confirmed opt-in or a chat (ADR 0029).
    retired: frozenset[str] = frozenset()
    # The chat clients whose tokens the relay exchanges while it is planned (each carries
    # the relay's audience mapper); empty while it is not.
    chat_clients: tuple[str, ...] = ()
    # The realm roles each exchange scope maps from its pairings' `roles` (ADR 0040).
    scope_roles: dict[str, frozenset[str]] = field(default_factory=dict)
    # Installed add-ons whose declarations differ from their confirmed names
    # (`confirmed_modules`): what to tell the operator, and the service accounts, audiences
    # and exchange scopes the sync leaves as they are.
    warnings: list[str] = field(default_factory=list)
    held_accounts: frozenset[str] = frozenset()
    # (account, owner attribute): what those add-ons still declare and the realm holds as
    # theirs is not removed either, also where the register lost its row.
    held_declared: frozenset[tuple[str, str]] = frozenset()
    held_audiences: frozenset[str] = frozenset()
    held_scopes: frozenset[str] = frozenset()
    # Roles of changed add-ons: a token scope that has one keeps it. Who may see the add-on
    # is in the manifest that is not read, so it is no reason to take a role away.
    held_token_roles: frozenset[str] = frozenset()
    # The clients the register marks as preferences readers, and (module, client) for the
    # declared key of one that is not set up as a reader now (`apply_keys`).
    prefs_readers: frozenset[str] = frozenset()
    idle_readers: frozenset[tuple[str, str]] = frozenset()
    # The confirmed service grants the plan assigns: audience -> account -> effect letters.
    service_grants: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)


def _resolve_person(value: object, module: Module, label: str) -> str:
    if not isinstance(value, str):
        raise RealmSyncError(f"{label}: must be a string")
    match = _PLACEHOLDER_RE.match(value)
    if match:
        key = match.group(1)
        resolved = module.install_input.get(key, "")
        if not resolved or kcs._unset(resolved) or resolved.startswith("GENERATE_"):
            raise RealmSyncError(
                f"{label}: placeholder ${{{key}}} is not resolved from the install input "
                f"of {module.name}"
            )
        value = resolved
    if not _SUBJECT_RE.match(value):
        raise RealmSyncError(f"{label}: not a person identifier")
    return value


@dataclass(frozen=True)
class Account:
    """One declared service account, checked."""

    id: str
    module: str
    purpose: dict[str, str]
    owner_sub: str
    deputy_sub: str
    roles: tuple[str, ...]
    audiences: tuple[str, ...]
    effects: tuple[str, ...]
    # With the audience papaia-people: the declared `module_members.fields`.
    person_fields: tuple[str, ...] = ()


def _person_fields(declared: object, label: str) -> tuple[str, ...]:
    """The fields `module_members:` declares, in the order of MEMBER_FIELDS; none without
    the key."""
    if declared is None:
        return ()
    fields = declared.get("fields") if isinstance(declared, dict) else None
    if (
        not isinstance(fields, list)
        or set(declared) != {"fields"}
        or not all(isinstance(f, str) and f in MEMBER_FIELDS for f in fields)
        or len(set(fields)) != len(fields)
    ):
        raise RealmSyncError(
            f"{label}: module_members must be a mapping with `fields`, distinct values out of "
            f"{', '.join(MEMBER_FIELDS)}"
        )
    return tuple(f for f in MEMBER_FIELDS if f in fields)


def _names_list(value: object, limit: int, label: str) -> list:
    if not isinstance(value, list) or len(value) > limit or len(set(map(str, value))) != len(value):
        raise RealmSyncError(f"{label} must be a list of at most {limit} distinct names")
    return value


def _purpose(value: object, label: str) -> dict[str, str]:
    if not isinstance(value, dict) or not value or set(value) - {"de", "en"}:
        raise RealmSyncError(f"{label}: purpose must be a mapping with de and/or en")
    for text in value.values():
        if (
            not isinstance(text, str)
            or not 1 <= len(text) <= 80
            or not _PLAIN_TEXT_RE.fullmatch(text)
            or _LINK_RE.search(text)
        ):
            raise RealmSyncError(f"{label}: purpose must be plain text of 1 to 80 characters")
    return dict(value)


def account_limits(
    register: Register,
    account: str,
    module: str,
    roles: list,
    audiences: list,
    granted: frozenset[str] = frozenset(),
) -> tuple[list, list, list[str]]:
    """(roles, audiences, notes): what a service account may get of what it declares. One
    from the installation register holds roles of its own module and `prefs-read` only and
    names audiences of its own namespace, and besides them the foreign audiences the
    operator confirmed for it (`granted`, ADR 0060; ADR 0049); every other account keeps its
    lists."""
    row = register.installed.get((account, "service-account"))
    if row is None:
        return roles, audiences, []

    def may_hold(role: object) -> bool:
        entry = register.roles.get(role) if isinstance(role, str) else None
        return isinstance(role, str) and name_layers.may_hold(
            module, role, entry.owner if entry is not None else None
        )

    def own(audience: object) -> bool:
        if not isinstance(audience, str):
            return False
        if audience in granted:
            return True
        found = register.installed.get((audience, "audience"))
        return found is not None and found.namespace == row.namespace

    notes = [
        f"service account {account}: role {role!r} is not assigned; an account of an installed "
        "add-on holds roles of its own module and prefs-read only"
        for role in roles
        if not may_hold(role)
    ]
    notes += [
        f"service account {account}: audience {audience!r} is not assigned; an account of an "
        "installed add-on reaches audiences of its own namespace only"
        for audience in audiences
        if not own(audience)
    ]
    return [r for r in roles if may_hold(r)], [a for a in audiences if own(a)], notes


def _granted_only(register: Register, account: Account, audience: str) -> bool:
    """Whether `audience` is on the account of an installed add-on only because a grant let
    it through `account_limits`: a foreign audience, not one of its own namespace."""
    row = register.installed.get((account.id, "service-account"))
    if row is None:
        return False
    own = register.installed.get((audience, "audience"))
    return own is None or own.namespace != row.namespace


def core_audience_refusal(served_by: str | None, audience: str) -> str | None:
    """Why an audience served by a module of the core is not granted: only those named in
    CORE_GRANTABLE_AUDIENCES are. None for the audience of an add-on."""
    if served_by in CORE_OWNERS and audience not in CORE_GRANTABLE_AUDIENCES:
        return f"{audience} is an audience of the core that is not on the list of grantable ones"
    return None


def offered_effects(entry: dict) -> set[str]:
    """The effect letters the operations of an `exposes` entry declare and a client can be
    released for (OPERATION_LETTERS)."""
    letters: set[str] = set()
    operations = entry.get("operations")
    for operation in operations if isinstance(operations, list) else []:
        effect = operation.get("effect") if isinstance(operation, dict) else None
        if isinstance(effect, str) and effect in OPERATION_LETTERS:
            letters.add(OPERATION_LETTERS[effect])
    return letters


def _account_role_refusal(register: Register, module: str, role: str) -> str | None:
    """Why a service account of `module` never holds the registered `role`, None when it may.
    The kit checks the same where an add-on is built; an installation holds every add-on to
    it: roles its module may declare, and the shared ones."""
    entry = register.roles[role]
    if entry.owner == "papaia" or role.endswith("-admin"):
        return f"{role} is a platform or admin role; a service account never holds one"
    shared = name_layers.SHARED_SERVICE_ACCOUNT_ROLES
    if role not in shared and not entry.declared_by(module):
        return (
            f"role {role} {entry.refusal()}; a service account holds only roles of module "
            f"{module} or {', '.join(sorted(shared))}"
        )
    return None


def declaration_refusal(
    register: Register, name: str, manifest: dict, modules: frozenset[str] | set[str]
) -> str | None:
    """Why the realm is synced without the add-on `name` as its manifest declares it, None
    when nothing is against it: it serves an audience of another module
    (`audience_claim_refusal`), or a service account of it names a role it may not hold.
    `modules`: the active add-ons and the components of the suite. Every other fault of a
    declaration, a name the register does not list among them, is left to the plan.

    An add-on with names of its own (ADR 0049) is planned without such an audience or role
    instead (`_foreign_audience`, `account_limits`)."""
    exposes = manifest.get("exposes")
    own_names = name in register.installed_modules()
    for entry in exposes if isinstance(exposes, list) else ():
        if not isinstance(entry, dict):
            continue
        if not own_names:
            reason = audience_claim_refusal(
                register, name, entry.get("audience"), set(modules) - {name}
            )
            if reason is not None:
                return reason
        accounts = entry.get("service_accounts")
        for account in accounts if isinstance(accounts, list) else ():
            if not isinstance(account, dict):
                continue
            account_id, roles = account.get("id"), account.get("roles")
            if register.is_installed(account_id, "service-account"):
                continue
            for role in roles if isinstance(roles, list) else ():
                if not isinstance(role, str) or role not in register.roles:
                    continue
                reason = _account_role_refusal(register, name, role)
                if reason is not None:
                    return f"service account {account_id}: {reason}"
    return None


def held_back(
    config_dir: Path, repo_root: Path, root: dict[str, str] | None = None,
    register: Register | None = None,
) -> dict[str, str]:
    """The active add-ons that carry their name and are still left out of the realm sync
    because of what they declare: name -> `declaration_refusal`. Their clients are switched
    off like those of a withheld add-on, and the rest of the realm is synced."""
    from . import addon_names, catalog, provenance  # they import this module

    deployed = deployment.load(config_dir) or {}
    register = reading_register(config_dir) if register is None else register
    modules = catalog.module_names(repo_root, deployed)
    found = {}
    for name, origin in provenance.installed(config_dir, repo_root, root, deployed).items():
        if origin.refused:
            continue
        entry = next(e for e in deployment.active_addons(deployed) if e.get("name") == name)
        path = deployment.resolve_addon_path(entry, repo_root)
        if addon_names.unverified(config_dir, name, path) is not None:
            continue  # only its confirmed names are planned
        manifest, _ = deployment.load_addon_manifest(path)
        reason = declaration_refusal(register, name, manifest or {}, modules)
        if reason is not None:
            found[name] = reason
    return found


def _parse_accounts(
    accounts: object,
    module: Module,
    register: Register,
    label: str,
    notes: list[str] | None = None,
    granted: frozenset[tuple[str, str]] = frozenset(),
) -> list[Account]:
    """The service accounts of one exposes entry (security 1.9, kit exposes schema). A
    declaration that could never be created stops the sync before any change."""
    if not isinstance(accounts, list) or len(accounts) > 50:
        raise RealmSyncError(f"{label}: service_accounts must be a list of at most 50")
    parsed = []
    exchange_clients = register.exchange_clients()
    for account in accounts:
        if not isinstance(account, dict):
            raise RealmSyncError(f"{label}: a service account must be a mapping")
        unknown = sorted(str(k) for k in set(account) - _ACCOUNT_KEYS)
        if unknown:
            raise RealmSyncError(f"{label}: service account: unknown field {', '.join(unknown)}")
        sa_label = f"{label}: service account {account.get('id')}"
        name = register.check(account.get("id"), "service-account", sa_label)
        if not register.service_accounts[name].declared_by(module.name):
            raise RealmSyncError(f"{sa_label}: {register.service_accounts[name].refusal()}")
        if not _ACCOUNT_ID_RE.match(name):
            raise RealmSyncError(f"{sa_label}: a declared account is named svc-<module>-<purpose>")
        owner = _resolve_person(account.get("owner_sub"), module, f"{sa_label}: owner_sub")
        deputy = _resolve_person(account.get("deputy_sub"), module, f"{sa_label}: deputy_sub")
        if owner == deputy:
            raise RealmSyncError(f"{sa_label}: owner_sub and deputy_sub are the same person")
        missing = sorted(_ACCOUNT_REQUIRED - set(account))
        if missing:
            raise RealmSyncError(f"{sa_label}: missing field {', '.join(missing)}")
        if account["credential"] != "private_key_jwt":
            raise RealmSyncError(f"{sa_label}: credential must be private_key_jwt")
        if _names_list(
            account.get("realm_management_roles", []), 20, f"{sa_label}: realm_management_roles"
        ):
            raise RealmSyncError(
                f"{sa_label}: realm-management roles for a module's service account need a "
                "confirmation at installation, which the core does not offer yet; "
                "declare realm_management_roles: []"
            )
        effects = account["effects"]
        if (
            not isinstance(effects, list)
            or not effects
            or len(set(map(str, effects))) != len(effects)
            or not all(e in ACCOUNT_EFFECTS for e in effects)
        ):
            raise RealmSyncError(
                f"{sa_label}: effects must be distinct values out of {', '.join(ACCOUNT_EFFECTS)}"
            )
        declared_roles = _names_list(
            account.get("roles", []), MAX_ACCOUNT_ROLES, f"{sa_label}: roles"
        )
        declared_audiences = _names_list(
            account["audiences"], MAX_ACCOUNT_AUDIENCES, f"{sa_label}: audiences"
        )
        declared_roles, declared_audiences, withheld = account_limits(
            register, name, module.name, declared_roles, declared_audiences,
            frozenset(a for acc, a in granted if acc == name),
        )
        if notes is not None:
            notes.extend(withheld)
        roles = []
        for role in declared_roles:
            role = register.check(role, "role", f"{sa_label}: roles")
            # An installed add-on is left out for it before the plan (`held_back`).
            refusal = _account_role_refusal(register, module.name, role)
            if refusal is not None:
                raise RealmSyncError(f"{sa_label}: {refusal}")
            roles.append(role)
        audiences = []
        for audience in declared_audiences:
            audience = register.check(audience, "audience", f"{sa_label}: audiences")
            if audience in exchange_clients:
                raise RealmSyncError(
                    f"{sa_label}: audience {audience} exchanges tokens; a service account "
                    "never reaches it"
                )
            audiences.append(audience)
        parsed.append(
            Account(
                name,
                module.name,
                _purpose(account["purpose"], sa_label),
                owner,
                deputy,
                tuple(roles),
                tuple(audiences),
                tuple(effects),
                _person_fields(module.module_members, label)
                if MEMBERS_AUDIENCE in audiences else (),
            )
        )
    return parsed


def _account_spec(
    account: Account, audiences: list[str], scope_of: Callable[[str], str]
) -> ClientSpec:
    default_scopes = set(ACCOUNT_DEFAULT_SCOPES)
    if ACCOUNT_NAME_AUDIENCES & set(audiences):
        default_scopes.add(ACCOUNT_NAME_SCOPE)
    return ClientSpec(
        account.id,
        account.module,
        SERVICE_ACCOUNT,
        False,
        optional_scopes={scope_of(a) for a in audiences},
        default_scopes=default_scopes,
        role_scope=set(account.roles),
        record={
            "papaia.owner_sub": account.owner_sub,
            "papaia.deputy_sub": account.deputy_sub,
            "papaia.purpose": json.dumps(account.purpose, sort_keys=True, ensure_ascii=False),
            "papaia.effects": ",".join(account.effects),
            "papaia.rotation_days": str(ROTATION_DAYS),
        },
    )


def _check_delegation(delegation: object, module: Module, label: str) -> str:
    """The holder client of a valid `delegation`, or RealmSyncError."""
    if not isinstance(delegation, dict):
        raise RealmSyncError(f"{label}: delegation must be a mapping")
    unknown = sorted(str(k) for k in set(delegation) - _DELEGATION_KEYS)
    if unknown:
        raise RealmSyncError(f"{label}: delegation: unknown field {', '.join(unknown)}")
    purposes = delegation.get("purposes")
    if not isinstance(purposes, list) or not purposes:
        raise RealmSyncError(f"{label}: delegation needs at least one purpose")
    holders = {m: c for m, c in HOLDERS.values()}
    if module.name not in holders:
        raise RealmSyncError(
            f"{label}: delegation is held only by {', '.join(sorted(holders))}, "
            f"not by {module.name}"
        )
    for purpose in purposes:
        if not isinstance(purpose, str) or purpose not in PURPOSES:
            raise RealmSyncError(f"{label}: delegation: unknown purpose {purpose!r}")
        holder = HOLDERS[purpose.split(".", 1)[0]][0]
        if holder != module.name:
            raise RealmSyncError(
                f"{label}: delegation purpose {purpose} belongs to {holder}, not {module.name}"
            )
    idle = delegation.get("max_idle_days", MAX_IDLE_DAYS)
    age = delegation.get("max_age_days", MAX_AGE_DAYS)
    for key, value, limit in (
        ("max_idle_days", idle, MAX_IDLE_DAYS),
        ("max_age_days", age, MAX_AGE_DAYS),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= limit:
            raise RealmSyncError(f"{label}: delegation: {key} must be 1 to {limit}")
    if age < idle:
        raise RealmSyncError(f"{label}: delegation: max_age_days is below max_idle_days")
    return holders[module.name]


def _check_identity(entry: dict, label: str) -> tuple[str, ...] | None:
    """The declared identity kinds of an exposes entry, or None if it declares none."""
    if "identity" not in entry:
        return None
    value = entry["identity"]
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(v, str) and v in IDENTITIES for v in value)
        or len(set(value)) != len(value)
    ):
        raise RealmSyncError(f"{label}: identity must be distinct values out of {IDENTITIES}")
    return tuple(value)


def _check_origins(value: object, register: Register, chain_owner: str, label: str) -> tuple:
    """`upstream_origins` of the chain holder: registered clients of the first delivery,
    never a Data client."""
    label = f"{label}: upstream_origins"
    if not isinstance(value, list):
        raise RealmSyncError(f"{label} must be a list of client ids")
    if not value or len(value) > _MAX_ORIGINS:
        raise RealmSyncError(f"{label} needs at least one and at most {_MAX_ORIGINS} origins")
    origins: list[str] = []
    for origin in value:
        name = register.check(origin, "client", label)
        if name in origins:
            raise RealmSyncError(f"{label}: {name} is listed twice")
        if register.clients[name].owner == chain_owner:
            raise RealmSyncError(f"{label}: {name} is a Data client; Data is never its own origin")
        if name not in CHAIN_ORIGINS:
            raise RealmSyncError(
                f"{label}: {name} is not a chain origin in this release "
                f"(only {', '.join(CHAIN_ORIGINS)})"
            )
        origins.append(name)
    return tuple(origins)


def _grant(*grants: str) -> dict:
    return {"condition": "grant-type", "configuration": {"grant_types": list(grants)}}


def _scope_condition(scope: str, kind: str, *, negative: bool = False) -> dict:
    """Requests with the scope; with `negative`, every request without it."""
    configuration: dict = {"type": kind, "scopes": [scope]}
    if negative:
        configuration["is-negative-logic"] = True
    return {"condition": "client-scopes", "configuration": configuration}


def _attribute_condition(key: str, value: str, *, negative: bool = False) -> dict:
    """Clients with the attribute `key=value` (an exact value; Keycloak has no wildcard
    here); with `negative`, every client without it."""
    configuration: dict = {"attributes": json.dumps([{"key": key, "value": value}])}
    if negative:
        configuration["is-negative-logic"] = True
    return {"condition": "client-attributes", "configuration": configuration}


def _owner_condition(owner: str) -> dict:
    """Clients with `papaia.owner=<owner>`."""
    return _attribute_condition(OWNER, _owner_value(owner))


def _claim(name: str, pattern: str) -> dict:
    """The subject token's claim `name` must match `pattern`; an empty pattern only asks
    for the claim to be present."""
    return {
        "executor": "jwt-claim-enforcer",
        "configuration": {"claim-name": name, "allowed-value": pattern},
    }


def _policy(
    name: str, purpose: str, conditions: list[dict], profile: str, mode: str | None = None
) -> dict:
    policy = {
        "name": name,
        "description": f"papaia.managed=true; {purpose}",
        "enabled": True,
        "conditions": conditions,
        "profiles": [profile],
    }
    if mode is not None:
        policy["mode"] = mode
    return policy


def _one_of(names: tuple[str, ...]) -> str:
    """An anchored pattern that matches exactly one of the names."""
    escaped = [re.escape(name) for name in names]
    return f"^{escaped[0]}$" if len(escaped) == 1 else f"^(?:{'|'.join(escaped)})$"


def _client_policies(
    clients: dict[str, ClientSpec],
    exchange_scopes: dict[str, str],
    person_audiences: set[str],
    origins: tuple[str, ...],
    chat_clients: tuple[str, ...] = (),
    members: bool = False,
    readers: frozenset[str] = frozenset(),
    preference_readers: dict[str, tuple[str, ...]] | None = None,
) -> tuple[dict[str, dict], dict[str, dict]]:
    """The client policies and profiles the identity provider enforces (security 1.4,
    1.5, 1.9). A `client-scopes` condition may only name a scope that exists, so every
    policy here names planned exchange scopes only. `readers` are the audiences whose
    account of READ_ONLY_ACCOUNTS is planned with them; `preference_readers` maps each
    active preferences reader to the clients whose tokens it may exchange."""
    policies: dict[str, dict] = {}
    scope_of = {audience: scope for scope, audience in exchange_scopes.items()}

    # Exactly one audience: a request that asks for two aud-* scopes of a client is
    # rejected, one policy per pair (k*(k-1)/2 per client, at most 66). No grant-type
    # condition: the rule holds for a sign-in (authorization request, code, refresh) as
    # for a token exchange, so Flow's console cannot sign in with aud-flow and a task
    # source at once (Keycloak 26.7.0 evaluates `client-scopes` on each of them).
    for spec in clients.values():
        audiences = sorted(exchange_scopes[s] for s in spec.optional_scopes if s in exchange_scopes)
        for x, y in itertools.combinations(audiences, 2):
            name = f"{PAIR_POLICY_PREFIX}{x}-{y}"
            policies[name] = _policy(
                name,
                f"rejects a sign-in or token exchange for both {x} and {y}",
                [
                    _scope_condition(scope_of[x], "Optional"),
                    _scope_condition(scope_of[y], "Optional"),
                ],
                REJECT_PROFILE,
            )

    # Person-only audiences: no client_credentials, and an exchange only with a subject
    # token that carries `sid` (service tokens carry none). "Any" also catches the scope
    # as a default scope. Mode STRICT: Keycloak 26.7.0 asks every policy on each token
    # request and response, and `grant-type` abstains on the code-to-token request and on
    # every response. In the default mode `client-scopes` alone would decide there, so a
    # person's own code-flow sign-in with the scope would be rejected (`invalid_grant`);
    # STRICT counts the abstention as not met. `client-scopes` reads the scope of the
    # request or of its client session and never abstains on a client_credentials request
    # or an exchange, so both refusals stay.
    for audience in sorted(person_audiences):
        scope = scope_of.get(audience)
        if scope is None:
            continue
        name = f"{PERSON_POLICY_PREFIX}{audience}-client-credentials"
        refused = [_grant("client_credentials"), _scope_condition(scope, "Any")]
        purpose = f"{audience} admits persons only: no client_credentials"
        if audience == MEMBERS_AUDIENCE and members:
            refused.append(_attribute_condition(MEMBERS_ATTRIBUTE, "true", negative=True))
            purpose += ", except the accounts confirmed to list their module's persons"
        if audience in readers:
            refused.append(_attribute_condition(READ_ONLY_ATTRIBUTE, "true", negative=True))
            purpose += f", except {READ_ONLY_ACCOUNTS[audience]}, which reads it"
        policies[name] = _policy(
            name,
            purpose,
            refused,
            REJECT_PROFILE,
            mode=PERSON_POLICY_MODE,
        )
        name = f"{PERSON_POLICY_PREFIX}{audience}-exchange"
        policies[name] = _policy(
            name,
            f"{audience} admits persons only: an exchange needs a subject token with sid",
            [_grant(TOKEN_EXCHANGE_GRANT), _scope_condition(scope, "Any")],
            PERSON_PROFILE,
            mode=PERSON_POLICY_MODE,
        )

    profiles: dict[str, dict] = {}
    if CHAIN_HOLDER in clients:
        owner = clients[CHAIN_HOLDER].owner
        origin = origins[0] if len(origins) == 1 else f"({'|'.join(origins)})"
        # The holder is named positively by its own attribute: the owner attribute is
        # shared by both Data clients, and a scope condition would open a gap as soon as
        # the scope is assigned again.
        policies["data-chain"] = _policy(
            "data-chain",
            "Data re-exchanges only tokens of its upstream origins issued for papaia-data alone",
            [_grant(TOKEN_EXCHANGE_GRANT), _attribute_condition(CHAIN_HOLDER_MARK, "true")],
            "data-chain",
        )
        profiles["data-chain"] = [_claim("azp", f"^{origin}$"), _claim("aud", f"^{CHAIN_HOLDER}$")]
        # Every other Data client (papaia-data-ui) exchanges only its own session token, in
        # one hop: a token it got from an exchange carries an aud-* scope. Without the
        # holder's attribute both Data clients fall under this policy, which fails closed.
        policies["data-self"] = _policy(
            "data-self",
            "Data's own interface exchanges only its own session token, in one hop",
            [
                _grant(TOKEN_EXCHANGE_GRANT),
                _owner_condition(owner),
                _attribute_condition(CHAIN_HOLDER_MARK, "true", negative=True),
            ],
            "data-self",
        )
        profiles["data-self"] = [_claim("azp", f"^{DATA_UI}$"), _claim("scope", NO_EXCHANGE_SCOPE)]
        handover = exchange_scope("papaia-studio")
        if handover in exchange_scopes:
            policies["data-handover"] = _policy(
                "data-handover",
                "the handover to Studio only with the session token of Data's own interface",
                [
                    _grant(TOKEN_EXCHANGE_GRANT),
                    _owner_condition(owner),
                    _scope_condition(handover, "Optional"),
                ],
                "data-handover",
            )
            profiles["data-handover"] = [_claim("azp", f"^{DATA_UI}$")]

    if chat_relay.RELAY in clients and chat_clients:
        # The relay exchanges only the chat's tokens (ADR 0029): the subject token's `azp`
        # is a chat client that runs. Named by its own attribute, which no other client
        # carries.
        policies[chat_relay.POLICY] = _policy(
            chat_relay.POLICY,
            "the chat relay exchanges only subject tokens issued to the chat",
            [_grant(TOKEN_EXCHANGE_GRANT), _attribute_condition(chat_relay.MARK, "true")],
            chat_relay.POLICY,
        )
        profiles[chat_relay.POLICY] = [_claim("azp", _one_of(chat_clients))]

    # Preferences readers (ADR 0046 no. 4). The identity provider itself asks that the
    # reader is an audience of the subject token; the token's `azp` must in addition be a
    # known caller of the reader (never the reader, so its own tokens are refused), and it
    # must be a person's. `aud` is not matched here: `jwt-claim-enforcer` refuses a claim
    # with several values, and a chat token names several audiences. Named by an attribute
    # of its own, which no other client carries.
    for client_id, callers in sorted((preference_readers or {}).items()):
        name = f"{PREFS_READ_POLICY_PREFIX}{client_id}"
        conditions = [
            _grant(TOKEN_EXCHANGE_GRANT),
            _attribute_condition(PREFS_READ_CLIENT_MARK, client_id),
        ]
        policies[name] = _policy(
            name,
            f"{client_id} exchanges only a person's token of a known caller of its own",
            conditions,
            name,
        )
        profiles[name] = [
            _claim("azp", _one_of(callers) if callers else NO_CLIENT),
            _claim("sid", ""),
        ]
        # A request without the scope of the preferences would yield a token with none of
        # its audiences; it is refused (STRICT as for the person policies above).
        policies[f"{name}-scope"] = _policy(
            f"{name}-scope",
            f"{client_id} exchanges for {PREFS_AUDIENCE} only",
            [
                *conditions,
                _scope_condition(scope_of[PREFS_AUDIENCE], "Optional", negative=True),
            ],
            REJECT_PROFILE,
            mode=PERSON_POLICY_MODE,
        )

    executors = {
        REJECT_PROFILE: [{"executor": "reject-request", "configuration": {}}],
        PERSON_PROFILE: [_claim("sid", "")],
        **profiles,
    }
    used = {p for policy in policies.values() for p in policy["profiles"]}
    return policies, {
        name: {
            "name": name,
            "description": "papaia.managed=true; profile of the realm sync",
            "executors": executors[name],
        }
        for name in sorted(used)
    }


def _managed_policy(name: str) -> bool:
    return (
        name.startswith((PAIR_POLICY_PREFIX, PERSON_POLICY_PREFIX, PREFS_READ_POLICY_PREFIX))
        or name in CHAIN_POLICIES
        or name == chat_relay.POLICY
    )


def _list(mapping: dict, key: str, label: str) -> list:
    value = mapping.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise RealmSyncError(f"{label}: {key} must be a list")
    return value


def _declared_roles(register: Register, module: str, entry: dict, label: str) -> set[str]:
    """The roles the exposes entry declares in `roles[]` for `module`; RealmSyncError for
    one the module may not declare."""
    found: set[str] = set()
    for role in _list(entry, "roles", label):
        if not isinstance(role, dict):
            raise RealmSyncError(f"{label}: a role must be a mapping")
        unknown = sorted(str(k) for k in set(role) - _ROLE_KEYS)
        if unknown:
            raise RealmSyncError(f"{label}: role: unknown field {', '.join(unknown)}")
        name = register.check(role.get("name"), "role", label)
        if not register.roles[name].declared_by(module):
            raise RealmSyncError(f"{label}: role {name} {register.roles[name].refusal()}")
        if register.roles[name].test_profile_only:
            raise RealmSyncError(f"{label}: role {name} exists only in the test profile")
        found.add(name)
    return found


def build_plan(
    register: Register,
    modules: list[Module],
    pairings: list[Pairing],
    *,
    core_audiences: frozenset[str] = frozenset(),
    profile_audiences: dict[str, frozenset[str]] | None = None,
    profile_roles: list[Module] | tuple[Module, ...] = (),
    platform_pairings: list[Pairing] | tuple[Pairing, ...] = (),
    template_pairs: frozenset[tuple[str, str]] = frozenset(),
    relay_eligible: dict[str, str] | None = None,
    relay_jwks: list[dict] | None = None,
    chat_clients: tuple[str, ...] = tuple(chat_relay.CHAT_CLIENTS),
    members_confirmed: dict[tuple[str, str], frozenset[str]] | None = None,
    person_policies: bool = True,
    external_idp: bool = False,
    service_grants: list[ServiceGrant] | tuple[ServiceGrant, ...] = (),
) -> Plan:
    """The target state of the managed objects; RealmSyncError for anything not
    acceptable. Nothing is read from or written to Keycloak here. `core_audiences` are
    the audiences the core serves itself under its active profiles (persons only);
    `profile_audiences` the audiences of the servers of core profiles without a module,
    with the identity kinds they admit (core_profile_audiences), served like an add-on's
    but with the client of the realm template; `profile_roles` the core profiles of
    CORE_PROFILE_ROLE_OWNERS that are on (core_profile_roles), of which only the roles and
    the roles their widgets name are planned;
    `platform_pairings` the exchange rights the sync sets itself for them;
    `template_pairs` the (client, audience) of ordinary pairings whose client is one of the
    realm template and installed (me_connect.template_pairs): they still need a confirmed
    pairing, like any other.
    `relay_eligible` are the audiences an opt-in of the chat relay may name ({audience:
    add-on}, lib/chat_relay.eligible), `relay_jwks` the public keys of the relay's key
    file (None: no file) and `chat_clients` the chat clients that run (chat_relay.
    chat_clients; none: the relay is not planned). `person_policies` is False where the
    sync sets no client policy (external identity provider): nothing then makes a shared
    audience person-only, so there is none to refuse. `external_idp`: the installation
    signs in with an external identity provider. A preferences reader (ADR 0046) then
    needs no public key here, since the core writes no client; on the bundled Keycloak its
    pairing is assigned only with the key, also for a plan without client policies.
    `service_grants` are the confirmed grants of service accounts to audiences another
    module serves for services (`counted_service_grants`, ADR 0060); without any the plan is
    the one it was before them."""
    # Only an audience a grant may name at all passes `account_limits`: the declaration of an
    # account that names any other one is then read as it is without the grant.
    granted_pairs = frozenset(
        (g.account, g.audience) for g in service_grants
        if g.confirmed and g.audience in register.audiences
        and grantable_audience_refusal(register, g.audience) is None
    )
    clients: dict[str, ClientSpec] = {}
    own_roles: dict[str, set[str]] = {}
    visible: set[str] = set()
    holders: set[str] = set()
    audiences: set[str] = set()
    paperless_modules: set[str] = set()
    # The identity kinds each installed audience accepts (exposes `identity`).
    identities: dict[str, set[str]] = {}
    # The effect letters the declared operations of each installed audience carry.
    offered: dict[str, set[str]] = {}
    served_by: dict[str, str] = {}
    accounts: list[Account] = []
    notes: list[str] = []
    product_clients = register.product_clients()

    def manage(client_id: str, owner: str) -> None:
        if client_id in clients:
            if clients[client_id].owner != owner:
                raise RealmSyncError(
                    f"client {client_id} is claimed by {clients[client_id].owner} and {owner}"
                )
            return
        entry = product_clients[client_id]
        kind = client_kind(register, client_id)
        clients[client_id] = ClientSpec(client_id, owner, kind, entry.token_exchange)

    declared_modules = modules
    modules, drifted = confirmed_modules(register, modules)
    installed_modules = register.installed_modules()
    held = [row for name in drifted for row in register.installed_of(name)]
    held_audiences = frozenset(row.name for row in held if row.kind == "audience") | {
        audience for module in declared_modules for audience in module.recorded_audiences
    }
    # Roles an installed add-on wants in the token scope: its own only.
    installed_visible: dict[str, set[object]] = {}
    # Roles the widgets of a module name (of every module: its own roles only).
    widget_visible: dict[str, set[str]] = {}

    chain_owner = register.clients[CHAIN_HOLDER].owner
    person_audiences: set[str] = set()
    # audience -> the first entry that uses it for a personal area, or lists `service` on it.
    personal_areas: dict[str, str] = {}
    for_services: dict[str, str] = {}
    origins: tuple[str, ...] | None = None

    names = [m.name for m in modules]
    for module in modules:
        label = f"module {module.name}"
        if not isinstance(module.name, str) or not _NAME_RE.match(module.name):
            raise RealmSyncError(f"{label}: not a module name")
        if names.count(module.name) > 1:
            raise RealmSyncError(f"{label}: installed twice")
        if not isinstance(module.exposes, list):
            raise RealmSyncError(f"{label}: exposes must be a list")
        roles = own_roles.setdefault(module.name, set())
        for entry in module.exposes:
            if not isinstance(entry, dict):
                raise RealmSyncError(f"{label}: an exposes entry must be a mapping")
            entry_label = f"{label}, entry {entry.get('id')}"
            identity = _check_identity(entry, entry_label)
            for key in ("downstream", "upstream_origins"):
                if key in entry and module.name != chain_owner:
                    raise RealmSyncError(
                        f"{entry_label}: only the chain holder {CHAIN_HOLDER} declares {key}"
                    )
            if "upstream_origins" in entry:
                found = _check_origins(
                    entry["upstream_origins"], register, chain_owner, entry_label
                )
                if origins is not None and found != origins:
                    raise RealmSyncError(f"{entry_label}: upstream_origins differ between entries")
                origins = found
            if "audience" in entry:
                audience = entry["audience"]
                foreign = _foreign_audience(register, module.name, audience, installed_modules)
                if foreign is not None:
                    notes.append(f"{entry_label}: {foreign}; ignored")
                elif isinstance(audience, str) and audience in register.audiences:
                    audiences.add(audience)
                    if audience == PAPERLESS_AUDIENCE:
                        paperless_modules.add(module.name)
                    identities.setdefault(audience, set()).update(identity or ())
                    offered.setdefault(audience, set()).update(offered_effects(entry))
                    served_by.setdefault(audience, module.name)
                    if audience in product_clients:
                        manage(audience, module.name)
                    person_only = audience in PERSON_ONLY_AUDIENCES or entry.get("kind") == "me"
                    if person_only and identity and "service" in identity:
                        raise RealmSyncError(
                            f"{entry_label}: {audience} admits persons only; "
                            "identity must not list service"
                        )
                    if entry.get("kind") == "me":
                        personal_areas.setdefault(audience, entry_label)
                    if identity and "service" in identity:
                        for_services.setdefault(audience, entry_label)
                    if person_only or identity == ("person",):
                        person_audiences.add(audience)
                elif isinstance(audience, str) and register.successor(audience, "audience"):
                    register.check(audience, "audience", entry_label)
                else:
                    notes.append(f"{entry_label}: audience {audience!r} is not registered")
            roles |= _declared_roles(register, module.name, entry, entry_label)
            for surface in _list(entry, "ui", entry_label):
                if not isinstance(surface, dict):
                    raise RealmSyncError(f"{entry_label}: a ui surface must be a mapping")
                for role in _list(surface, "visible_for_roles", entry_label):
                    if module.name in installed_modules:
                        installed_visible.setdefault(module.name, set()).add(str(role))
                        continue
                    visible.add(register.check(role, "role", f"{entry_label}: visible_for_roles"))
            if "delegation" in entry:
                holders.add(_check_delegation(entry["delegation"], module, entry_label))
            if "service_accounts" in entry:
                accounts += _parse_accounts(
                    entry["service_accounts"], module, register, entry_label, notes,
                    granted_pairs,
                )
        widget_visible[module.name] = _widget_roles(module)
        if module.name in register.declarers:
            for client_id, entry in product_clients.items():
                if entry.declared_by(module.name):
                    manage(client_id, module.name)

    # The roles of core profiles without a module (`rag-user` of `rag`): created and in the
    # token scope like a module's; nothing else of the profile is planned here.
    for module in profile_roles:
        label = f"core profile module {module.name}"
        if module.name in own_roles:
            raise RealmSyncError(f"{label}: also installed as a module")
        if not isinstance(module.exposes, list):
            raise RealmSyncError(f"{label}: exposes must be a list")
        roles = own_roles.setdefault(module.name, set())
        for entry in module.exposes:
            if not isinstance(entry, dict):
                raise RealmSyncError(f"{label}: an exposes entry must be a mapping")
            entry_label = f"{label}, entry {entry.get('id')}"
            roles |= _declared_roles(register, module.name, entry, entry_label)
        widget_visible[module.name] = _widget_roles(module)

    # A widget's roles reach the workplace like the roles of a page: in the token scope.
    for name, wanted_roles in sorted(widget_visible.items()):
        visible |= wanted_roles & own_roles[name]
    for name, wanted_roles in sorted(installed_visible.items()):
        visible |= wanted_roles & own_roles[name]
        for role in sorted(wanted_roles - own_roles[name]):
            notes.append(
                f"module {name}: visible_for_roles: {role!r} is not a role of this add-on; it "
                "is not added to the token scope"
            )

    for audience in sorted(core_audiences):
        register.check(audience, "audience", "core audience")
        if register.clients.get(audience) is None or register.clients[audience].owner != "papaia":
            raise RealmSyncError(f"core audience {audience}: not a client of the core")
        audiences.add(audience)
        identities.setdefault(audience, set()).add("person")
        person_audiences.add(audience)
        manage(audience, "papaia")

    # The servers of core profiles without a module (the tool server of `rag`): installed,
    # so a confirmed pairing to them is active as with the add-on that serves the same
    # audience; their client stays the one of the realm template (Fidonis/papaia#666),
    # except for the audiences of PROFILE_BEARER_CLIENTS, which the template does not carry.
    for audience, admitted in sorted((profile_audiences or {}).items()):
        register.check(audience, "audience", "core profile audience")
        audiences.add(audience)
        if audience in PROFILE_BEARER_CLIENTS and audience in product_clients:
            manage(audience, PROFILE_BEARER_CLIENTS[audience])
        identities.setdefault(audience, set()).update(admitted)
        if "service" in admitted:
            for_services.setdefault(audience, "a server of the core")
        if audience in PERSON_ONLY_AUDIENCES or set(admitted) == {"person"}:
            person_audiences.add(audience)

    # A `kind: me` entry makes its audience person-only, for every entry that shares it: a
    # tool declared for services would get no token for it (ADR 0045).
    refusal = exposes.shared_audience_refusal(personal_areas, for_services)
    if person_policies and refusal:
        raise RealmSyncError(refusal)

    _plan_chat_relay(
        register,
        clients,
        pairings,
        audiences,
        relay_eligible or {},
        relay_jwks,
        chat_clients,
        notes,
        held_audiences,
    )

    exchange_scopes: dict[str, str] = {}
    template_scopes: dict[str, set[str]] = {}
    # The roles each active pairing declares, by (client, scope) (ADR 0040).
    paired_roles: dict[tuple[str, str], frozenset[str]] = {}
    # Pairs whose client no module declares: a client of the realm template.
    template = {(p.client, p.audience) for p in platform_pairings} | template_pairs
    # Before the pairings: a preferences reader is set up only with its public key.
    refused_keys: list[str] = []
    reader_keys = _plan_client_keys(register, modules, clients, notes, refused_keys)
    prefs_readers = register.prefs_readers()
    # (client, audience) of the pairings of `pairings.yaml` that are assigned.
    assigned: set[tuple[str, str]] = set()
    for pairing in pairings:
        text = f"{pairing.client} -> {pairing.audience} ({''.join(pairing.effects)})"
        pair = (pairing.client, pairing.audience)
        if not pairing.confirmed:
            notes.append(f"pairing waiting for approval, not assigned: {text}")
        elif pairing.audience not in audiences or (
            pairing.client not in clients and pair not in template
        ):
            notes.append(f"pairing inactive until both sides are installed: {text}")
        elif (
            pairing.client in prefs_readers
            and not external_idp
            and (reader_keys.get(pairing.client) or ("", "", None))[2] is None
        ):
            notes.append(
                "pairing waiting for the public key its add-on declares in client_keys, not "
                f"assigned: {text}"
            )
        else:
            assigned.add(pair)
            if pairing.client in prefs_readers:
                _set_up_prefs_reader(clients[pairing.client], reader_keys.get(pairing.client))
            scope = register.exchange_scope(pairing.audience)
            exchange_scopes[scope] = pairing.audience
            paired_roles[(pairing.client, scope)] = frozenset(pairing.roles)
            if pairing.client in clients:
                clients[pairing.client].optional_scopes.add(scope)
            else:
                # A client of the realm template. Where the platform sets the pair as well,
                # the scope is the one of that platform pairing.
                template_scopes.setdefault(pairing.client, set()).add(scope)

    for pairing in platform_pairings:
        text = f"{pairing.client} -> {pairing.audience} ({''.join(pairing.effects)})"
        entry = register.clients.get(pairing.client)
        if (
            (pairing.audience not in PLATFORM_AUDIENCES
             and (pairing.client, pairing.audience) not in PLATFORM_PAIRS)
            or entry is None
            or not entry.token_exchange
        ):
            raise RealmSyncError(f"platform pairing {text}: not one the realm sync sets")
        if pairing.audience not in audiences:
            notes.append(f"platform pairing inactive, {pairing.audience} is not served: {text}")
            continue
        scope = register.exchange_scope(pairing.audience)
        exchange_scopes[scope] = pairing.audience
        if pairing.client in clients:
            clients[pairing.client].optional_scopes.add(scope)
        else:
            # Still a client of the realm template (keycloak_role_sync): the sync keeps
            # this one scope on it and nothing else of its settings.
            template_scopes.setdefault(pairing.client, set()).add(scope)

    # Sign-in scopes come from the declaration, not from a pairing: an optional `aud-*`
    # scope the client asks for at sign-in, while both sides are installed.
    for client_id, sign_in in SIGN_IN_AUDIENCES.items():
        for audience in sign_in:
            if client_id in clients and audience in audiences:
                scope = register.exchange_scope(audience)
                exchange_scopes[scope] = audience
                clients[client_id].optional_scopes.add(scope)

    for holder in holders:
        clients[holder].optional_scopes.add(OFFLINE)
    scope_roles = _plan_scope_roles(clients, template_scopes, exchange_scopes, paired_roles,
                                    notes)

    paired = {p.client for p in pairings}
    for client_id, (module_name, _, _) in sorted(reader_keys.items()):
        if client_id not in paired:
            notes.append(
                f"module {module_name}: client_keys: {client_id} exchanges no token until the "
                f"pairing {client_id} -> {PREFS_AUDIENCE} (r) is approved"
            )
    client_addresses = _plan_client_addresses(register, modules, clients, notes)
    decision_scopes = _plan_decision_scopes(register, modules, clients)

    # Service accounts: one client each, with the scopes of its installed audiences only.
    # It obtains an audience with client_credentials and scope=aud-<a>; no exchange.
    # Service grants (ADR 0060): the audience joins the accounts' own, checked again here
    # against what the exposing side declares now.
    granted_active: dict[str, dict[str, tuple[str, ...]]] = {}
    for grant in service_grants:
        if grant.revoked:
            continue
        text = f"service grant {grant.account} -> {grant.audience} ({''.join(grant.effects)})"
        position = next((i for i, a in enumerate(accounts) if a.id == grant.account), None)
        why = None
        if not grant.confirmed:
            why = "waiting for approval, not assigned"
        elif position is None:
            why = "inactive until the account is installed"
        elif grant.audience not in audiences:
            why = "inactive until the audience is installed"
        elif grant.audience in held_audiences:
            why = "not assigned while its add-on differs from its confirmed names"
        elif (refusal := grantable_audience_refusal(register, grant.audience)) is not None:
            why = f"not assigned: {refusal}"
        elif (refusal := core_audience_refusal(
            served_by.get(grant.audience), grant.audience
        )) is not None:
            why = f"not assigned: {refusal}"
        elif "service" not in identities.get(grant.audience, set()):
            why = f"not assigned: {grant.audience} offers no service identity"
        elif grant.served_by not in (None, served_by.get(grant.audience)):
            why = (
                f"not assigned: confirmed while {grant.served_by} served the audience, which "
                f"{served_by.get(grant.audience)} serves now; approve it again"
            )
        elif not set(grant.effects) <= offered.get(grant.audience, set()):
            why = (
                "not assigned: the effects are not all declared by the exposing entry "
                f"({''.join(e for e in EFFECTS if e in offered.get(grant.audience, set()))})"
            )
        effects = grant.effects
        if why is None:
            account = accounts[position]
            installed = (account.id, "service-account") in register.installed
            # An account is released for no more than it declares now, whatever was
            # confirmed: an add-on's for an earlier version of it, a module's account of the
            # platform register for a grant the operator gave with more than the account's
            # own declaration names. Where that leaves nothing the grant is inactive: no
            # scope is assigned, not one that releases nothing.
            declared = {OPERATION_LETTERS.get(e) for e in account.effects}
            effects = tuple(e for e in grant.effects if e in declared)
            if not effects:
                why = "inactive: the account declares none of these effects"
            elif grant.audience in account.audiences:
                pass
            elif installed:
                # An account of an installed add-on reaches what it asks for and what the
                # operator confirmed: a request that is gone takes the grant with it.
                why = "inactive: the add-on no longer asks for the audience"
            elif len(account.audiences) >= MAX_ACCOUNT_AUDIENCES:
                why = f"not assigned: at most {MAX_ACCOUNT_AUDIENCES} audiences per account"
            else:
                accounts[position] = replace(
                    account, audiences=(*account.audiences, grant.audience)
                )
        if why is None and effects != grant.effects:
            notes.append(
                f"{text}: released with {''.join(effects)} only, the effects the account "
                "declares"
            )
        if why is not None:
            notes.append(f"{text}: {why}")
            if position is not None and _granted_only(register, accounts[position], grant.audience):
                # The grant let the audience through `account_limits`; without a valid grant
                # the account does not reach it.
                accounts[position] = replace(
                    accounts[position],
                    audiences=tuple(a for a in accounts[position].audiences
                                    if a != grant.audience),
                )
            continue
        granted_active.setdefault(grant.audience, {})[grant.account] = effects

    members: dict[str, Account] = {}
    readers: dict[str, str] = {}  # audience of READ_ONLY_ACCOUNTS -> the account holding it
    for account in accounts:
        if account.id in clients:
            raise RealmSyncError(f"service account {account.id} is declared twice")
        active = []
        for audience in account.audiences:
            if audience not in audiences:
                notes.append(
                    f"service account {account.id}: audience {audience} is not installed; "
                    "its scope is assigned once it is"
                )
            elif audience == MEMBERS_AUDIENCE:
                granted = (members_confirmed or {}).get((account.module, account.id))
                if granted is not None and granted.issuperset(account.person_fields):
                    members[account.id] = account
                    active.append(audience)
                    exchange_scopes[register.exchange_scope(audience)] = audience
                else:
                    notes.append(
                        f"service account {account.id}: audience {audience} lists persons and "
                        "needs the operator's confirmation "
                        f"('papaia-ctl addon members allow {account.module}')"
                    )
            elif (
                account.id == READ_ONLY_ACCOUNTS.get(audience)
                and account.effects == ("read",)
                and not account.roles
                and audience not in held_audiences
            ):
                if audience in (profile_audiences or {}):
                    readers[audience] = account.id
                    active.append(audience)
                    exchange_scopes[register.exchange_scope(audience)] = audience
                else:
                    notes.append(
                        f"service account {account.id}: audience {audience} is assigned only "
                        "while the core's profile rag serves it; the server of an add-on does "
                        "not limit the account to reading"
                    )
            elif "service" not in identities.get(audience, set()):
                if audience in held_audiences:
                    notes.append(
                        f"service account {account.id}: audience {audience} is not assigned "
                        "while its add-on differs from its confirmed names"
                    )
                    continue
                only = (
                    f"; {account.id} may hold it with effects [read] and no role only"
                    if account.id == READ_ONLY_ACCOUNTS.get(audience)
                    else ""
                )
                raise RealmSyncError(
                    f"service account {account.id}: audience {audience} accepts persons only{only}"
                )
            else:
                active.append(audience)
                exchange_scopes[register.exchange_scope(audience)] = audience
        clients[account.id] = _account_spec(account, active, register.exchange_scope)
        if MEMBERS_AUDIENCE in account.audiences:
            clients[account.id].record[MEMBERS_ATTRIBUTE] = (
                "true" if account.id in members else "false"
            )
        if account.id in READ_ONLY_ACCOUNTS.values():
            clients[account.id].record[READ_ONLY_ATTRIBUTE] = (
                "true" if account.id in readers.values() else "false"
            )
    # The user of a service account keeps the default roles of the realm (`account_users`).
    # A role that the scope of a reading account mapped would reach its token, and with it
    # every grant made to that role, without a grant to the account itself. A role the
    # account does not hold is no safer: the identity provider leaves a scope that maps roles
    # out of the token of a user who holds none of them, audience included. So the scope
    # maps no role at all, for none of the clients that hold it.
    for audience, account_id in sorted(readers.items()):
        withheld = scope_roles.pop(register.exchange_scope(audience), None)
        if withheld:
            notes.append(
                f"audience {audience}: the roles {', '.join(sorted(withheld))} of its pairings "
                f"are not mapped while the service account {account_id} holds its scope"
            )

    roles = {name: "papaia" for name in PLATFORM_ROLES}
    for module_name, declared in own_roles.items():
        roles.update({name: module_name for name in declared})
    if ADMIN_ROLE in visible:
        visible.discard(ADMIN_ROLE)
        notes.append(f"visible_for_roles: {ADMIN_ROLE} is never in a module's token scope")
    for role in sorted(visible - set(roles)):
        notes.append(
            f"visible_for_roles: role {role} of {register.roles[role].owner} is not declared by "
            "an installed module; it enters the token scope once it exists"
        )
    for account in accounts:
        for role in sorted(set(account.roles) - set(roles)):
            notes.append(
                f"service account {account.id}: role {role} of {register.roles[role].owner} is "
                "not declared by an installed module; it is mapped once it exists"
            )
    for spec in clients.values():
        if spec.client_id in PRIVATE_KEY_JWT:
            spec.authenticator = "client-jwt"
        if spec.kind not in ("bearer", SERVICE_ACCOUNT):
            spec.default_scopes = (
                set(PERSON_CLIENT_SCOPES)
                if spec.client_id in PERSON_SCOPE_CLIENTS
                else set(DEFAULT_SCOPES)
            )
            spec.person_id = spec.client_id not in PERSON_SCOPE_CLIENTS
            # The tokens a preferences reader gets carry no role at all.
            spec.role_scope = (
                set()
                if spec.kind == PREFS_READER
                else own_roles.get(spec.owner, set()) | visible | set(MODULE_PLATFORM_ROLES)
            )
        # No client with token exchange holds an aud-* default scope (security 1.2):
        # Keycloak would put that audience into every token of the client.
        if spec.token_exchange and {s for s in spec.default_scopes if is_exchange_scope(s)}:
            raise RealmSyncError(f"client {spec.client_id}: an aud-* scope as a default scope")
    admin_members = {
        name for declared in own_roles.values() for name in declared if name.endswith("-admin")
    }
    legacy = frozenset(n for n in register.service_accounts if not _ACCOUNT_ID_RE.match(n))
    paperless_roles = None
    if paperless_modules:
        paperless_roles = frozenset().union(*(own_roles[m] for m in paperless_modules))
        if not paperless_roles:
            notes.append(
                f"module {', '.join(sorted(paperless_modules))} serves {PAPERLESS_AUDIENCE} but "
                "declares no role: the Paperless name list stays empty, the gate admits no name"
            )
    relay_chats = chat_clients if chat_relay.RELAY in clients else ()
    # Whose tokens an active preferences reader may exchange: the clients paired with the
    # reader's own audience and the running chats.
    preference_readers = {
        client_id: tuple(sorted(
            ({c for c, audience in assigned if audience == client_id} | set(chat_clients))
            - {client_id}
        ))
        for client_id, spec in clients.items()
        if spec.kind == PREFS_READER
    }
    policies, profiles = _client_policies(
        clients, exchange_scopes, person_audiences, origins or CHAIN_ORIGINS, relay_chats,
        members=bool(members), readers=frozenset(readers),
        preference_readers=preference_readers,
    )
    never = register.exchange_clients() - {CHAIN_HOLDER}
    return Plan(
        clients,
        roles,
        admin_members,
        exchange_scopes,
        notes,
        paperless_roles=paperless_roles,
        policies=policies,
        profiles=profiles,
        never_audiences=never,
        legacy_accounts=legacy,
        people_members={
            name: {
                "module": a.module,
                "roles": sorted(own_roles.get(a.module, set())),
                "fields": list(a.person_fields),
            }
            for name, a in members.items()
        },
        person_scope=any(PERSON_SCOPE in s.default_scopes for s in clients.values()),
        template_scopes=template_scopes,
        client_addresses=client_addresses,
        decision_scopes=decision_scopes,
        retired=frozenset() if chat_relay.RELAY in clients else frozenset({chat_relay.RELAY}),
        chat_clients=relay_chats,
        scope_roles=scope_roles,
        warnings=[
            f"add-on {name} differs from its confirmed names ({', '.join(difference)}): only "
            "the confirmed names are planned and its service accounts are left as they are; "
            "install or upgrade it again to confirm what it declares now"
            for name, difference in sorted(drifted.items())
        ]
        + refused_keys,
        held_accounts=frozenset(row.name for row in held if row.kind == "service-account"),
        held_declared=frozenset(
            (name, _owner_value(module.name))
            for module in declared_modules
            if module.name in drifted
            for name in (
                *(n for n, kind in declared_names(module) if kind == "service-account"),
                *module.recorded_accounts,
            )
        ),
        held_audiences=held_audiences,
        service_grants={a: dict(sorted(g.items())) for a, g in sorted(granted_active.items())},
        held_scopes=frozenset(register.exchange_scope(a) for a in held_audiences),
        held_token_roles=frozenset(
            name
            for module in declared_modules
            if module.changed
            for name in (
                *(r.name for r in register.installed_of(module.name) if r.kind == "role"),
                *module.recorded_roles,
            )
        ),
        prefs_readers=prefs_readers,
        idle_readers=frozenset(
            (module_name, client_id)
            for client_id, (module_name, _, _) in reader_keys.items()
            if clients[client_id].kind != PREFS_READER
        ),
    )


def _set_up_prefs_reader(spec: ClientSpec, declared: tuple[str, str, list[dict] | None]) -> None:
    """The bearer-only audience client of a tool server also exchanges the tokens it
    receives (ADR 0046 no. 3). `declared` is the module, key file and public keys of its
    `client_keys` declaration; None only where no client is written (external identity
    provider)."""
    spec.kind = PREFS_READER
    spec.token_exchange = True
    spec.authenticator = "client-jwt"
    if declared is not None:
        _, spec.key_file, keys = declared
        spec.jwks = keys or []


def _foreign_audience(
    register: Register, module: str, audience: object, installed: frozenset[str]
) -> str | None:
    """Why the installation layer keeps `module` away from `audience`: the audience of an
    installed add-on is that add-on's alone, and an installed add-on serves no audience the
    register gives to another. None for every other case."""
    if not isinstance(audience, str):
        return None
    row = register.installed.get((audience, "audience"))
    if row is not None:
        if row.owner == module:
            return None
        return f"audience {audience!r} belongs to the add-on {row.owner}"
    if module not in installed:
        return None
    return audience_claim_refusal(register, module, audience, register.owners)


def _plan_scope_roles(
    clients: dict[str, ClientSpec],
    template_scopes: dict[str, set[str]],
    exchange_scopes: dict[str, str],
    paired_roles: dict[tuple[str, str], frozenset[str]],
    notes: list[str],
) -> dict[str, frozenset[str]]:
    """The realm roles each `aud-*` scope maps (ADR 0040). Keycloak adds a scope's mapped
    roles that the person holds to every token issued with the scope, by any client that
    holds it. A scope therefore maps only the roles that every client able to widen its
    tokens with it declares in its confirmed pairing: a managed client, a client of the
    realm template (its platform pairing declares none) and a sign-in client (none
    either). A service account does not count here: it declares no pairing. Its user keeps
    the default roles of the realm beside those of its own token scope (`account_users`),
    so `build_plan` maps no role for a scope that a reading account holds."""
    holders: dict[str, set[str]] = {}
    for spec in clients.values():
        if spec.service_account:
            continue
        for scope in spec.optional_scopes | spec.default_scopes:
            if scope in exchange_scopes:
                holders.setdefault(scope, set()).add(spec.client_id)
    for client_id, scopes in template_scopes.items():
        for scope in scopes:
            holders.setdefault(scope, set()).add(client_id)
    planned: dict[str, frozenset[str]] = {}
    for scope in sorted(exchange_scopes):
        declared = {c: paired_roles.get((c, scope), frozenset()) for c in holders.get(scope, ())}
        if not any(declared.values()):
            continue
        common = frozenset.intersection(*declared.values())
        for client, wanted in sorted(declared.items()):
            withheld = sorted(wanted - common)
            if withheld:
                others = sorted(c for c, roles in declared.items() if not set(withheld) <= roles)
                notes.append(
                    f"pairing {client} -> {exchange_scopes[scope]}: roles {', '.join(withheld)} "
                    f"are not mapped; {scope} is also held without them by {', '.join(others)}"
                )
        if common:
            planned[scope] = common
    return planned


def accounts_without_audience(plan: Plan, audience: str, roles: frozenset[str]) -> list[str]:
    """The declared service accounts whose tokens lose `audience` once its scope maps
    `roles`: the identity provider leaves a scope that maps roles out of the token of a user
    who holds none of them (Fidonis/papaia#1131). Not the account of READ_ONLY_ACCOUNTS,
    whose scope maps no role (`build_plan`), nor one that declares a mapped role itself."""
    scopes = {s for s, a in plan.exchange_scopes.items() if a == audience}
    return sorted(
        spec.client_id
        for spec in plan.clients.values()
        if spec.service_account
        and scopes & spec.optional_scopes
        and not (
            READ_ONLY_ACCOUNTS.get(audience) == spec.client_id
            and spec.record.get(READ_ONLY_ATTRIBUTE) == "true"
        )
        and not roles & spec.role_scope
    )


def lost_audience_warning(
    audience: str, roles: frozenset[str], accounts: list[str], client: str = "<client>"
) -> str:
    """What the operator reads about `accounts_without_audience`, and the way out."""
    return (
        f"audience {audience}: with the roles {', '.join(sorted(roles))} of a pairing on its "
        f"scope, the tokens of the service account {', '.join(accounts)} lose the audience "
        f"{audience} and its server answers them with 401. To give it back, run 'papaia-ctl "
        f"pairing revoke --client={client} --audience={audience}' and then 'papaia-ctl realm "
        "sync'"
    )


def lost_audience_warnings(plan: Plan) -> list[str]:
    """One warning per audience whose pairing roles take it from a declared account."""
    found = []
    for scope, roles in sorted(plan.scope_roles.items()):
        audience = plan.exchange_scopes[scope]
        if accounts := accounts_without_audience(plan, audience, roles):
            found.append(lost_audience_warning(audience, roles, accounts))
    return found


def _plan_chat_relay(
    register: Register,
    clients: dict[str, ClientSpec],
    pairings: list[Pairing],
    audiences: set[str],
    eligible: dict[str, str],
    jwks: list[dict] | None,
    chat_clients: tuple[str, ...],
    notes: list[str],
    held: frozenset[str] = frozenset(),
) -> None:
    """The relay's client while at least one opt-in is confirmed and a chat runs (ADR
    0029). An opt-in is a pairing of the relay with an add-on's audience; one whose
    audience is served here but not by an add-on outside the suite (a suite server, a
    core audience) is refused, also while it waits. Its scopes are added with the other
    pairings. Without a chat the confirmed opt-ins wait: the relay serves no one."""
    relay = chat_relay.RELAY
    active = False
    for pairing in pairings:
        if pairing.client != relay:
            continue
        if pairing.audience in held and pairing.audience not in eligible:
            notes.append(
                f"pairing {relay} -> {pairing.audience}: its add-on differs from its confirmed "
                "names and offers no tool server for the chat now"
            )
            continue
        if pairing.audience in audiences and pairing.audience not in eligible:
            raise RealmSyncError(
                f"pairing {relay} -> {pairing.audience}: the audience is not eligible for "
                "the chat relay (only a tool server of an add-on outside the suite that "
                "serves persons and does not attach librechat); revoke the opt-in"
            )
        active = active or (pairing.confirmed and pairing.audience in audiences)
    if not active:
        return
    if not chat_clients:
        notes.append(
            "chat relay: no chat runs (the profile librechat is off); its confirmed opt-ins "
            "wait until the chat is switched on"
        )
        return
    entry = register.clients[relay]
    spec = ClientSpec(relay, entry.owner, client_kind(register, relay), entry.token_exchange)
    spec.authenticator = "client-jwt"
    spec.key_file = chat_relay.KEY_REF
    spec.jwks = list(jwks or [])
    spec.key_missing = jwks is None
    if jwks is None:
        notes.append(
            f"chat relay: no key file {chat_relay.KEY_REF}; the relay cannot exchange until "
            "papaia-ctl start writes it"
        )
    clients[relay] = spec


def client_kind(register: Register, client_id: str) -> str:
    """How a registered client signs in (security 1.2): `public`, `exchange-only` (the
    chain holder), `bearer` (a resource server that signs nobody in) or `confidential`."""
    entry = register.clients[client_id]
    if client_id in _PUBLIC:
        return "public"
    if client_id in _NO_SIGN_IN:
        return "exchange-only"
    if (
        client_id in register.audiences
        and not entry.token_exchange
        and client_id not in _SIGN_IN_AUDIENCES
    ):
        return "bearer"
    return "confidential"


def _plan_client_addresses(
    register: Register, modules: list[Module], clients: dict[str, ClientSpec], notes: list[str]
) -> dict[str, rh.ClientUris]:
    """`client_addresses[]`: the sign-in addresses of confidential clients the module owns
    and the sync manages, as exact paths on the host of one of the module's interfaces.
    Checked here, before any write; a client without a host name (`no_proxy`) gets none."""
    planned: dict[str, rh.ClientUris] = {}
    for module in modules:
        if module.client_addresses is None:
            continue
        label = f"module {module.name}"
        try:
            declarations = ca.parse(module.client_addresses, module.host_keys)
            ca.check_owner(declarations, module.name, register)
        except ca.ClientAddressError as exc:
            raise RealmSyncError(f"{label}: {exc}") from None
        for decl in declarations:
            spec = clients.get(decl.client)
            if spec is None or spec.kind != "confidential":
                raise RealmSyncError(
                    f"{label}: {decl.label}: {decl.client} is not a sign-in client the sync "
                    "manages"
                )
            base = module.hosts.get(decl.host_key)
            if base is None:
                notes.append(
                    f"{label}: {decl.label}: no host name for host key {decl.host_key} (no "
                    "proxy); the client gets no sign-in address"
                )
                planned[decl.client] = rh.ClientUris((), (), post_logout=(), declared=True)
                continue
            redirects, origins, post_logout, backchannel = ca.addresses(decl, base)
            planned[decl.client] = rh.ClientUris(
                redirects, origins, post_logout=post_logout, backchannel=backchannel,
                declared=True,
            )
    return planned


def _plan_decision_scopes(
    register: Register, modules: list[Module], clients: dict[str, ClientSpec]
) -> frozenset[str]:
    """`decision_clients[]`: the scope of the module's approvals as an optional scope of the
    confidential clients it names and owns. Checked here, before any write."""
    planned: set[str] = set()
    for module in modules:
        if module.decision_clients is None:
            continue
        label = f"module {module.name}"
        try:
            names = dc.parse(module.decision_clients)
            dc.check_owner(names, module.name, register)
        except dc.DecisionClientError as exc:
            raise RealmSyncError(f"{label}: {exc}") from None
        for name in names:
            spec = clients.get(name)
            if spec is None or spec.kind != "confidential":
                raise RealmSyncError(
                    f"{label}: {dc.KEY}: {name} is not a sign-in client the sync manages"
                )
            scope = dc.scope_name(module.name)
            planned.add(scope)
            spec.optional_scopes.add(scope)
    return frozenset(planned)


def _plan_client_keys(
    register: Register,
    modules: list[Module],
    clients: dict[str, ClientSpec],
    notes: list[str],
    warnings: list[str],
) -> dict[str, tuple[str, str, list[dict] | None]]:
    """`client_keys[]`: only clients the module owns and the sync manages, which
    authenticate (not public, not bearer-only, not a service account); the key file is
    read and checked here, before any write. A preferences reader (ADR 0046) is
    bearer-only until its pairing is approved: its declaration is checked like the others
    and returned, client -> (module, key file, public keys or None without a usable file).
    A refused declaration refuses the run. A refused key file, whatever its fault, is a
    warning and counts as no key: the client keeps no registered key (a reader loses its
    exchange), and the run applies the rest."""
    readers: dict[str, tuple[str, str, list[dict] | None]] = {}
    for module in modules:
        if module.client_keys is None:
            continue
        label = f"module {module.name}"
        try:
            declarations = ck.parse_declarations(module.client_keys, label)
        except ck.ClientKeyError as exc:
            raise RealmSyncError(str(exc)) from None
        for decl in declarations:
            entry = register.clients.get(decl.client)
            if entry is None or entry.test_profile_only:
                raise RealmSyncError(
                    f"{label}: client_keys: {decl.client!r} is not a registered client"
                )
            spec = clients.get(decl.client)
            # A preferences reader is the client of a tool server's audience: the register
            # names its repository, and the add-on that serves the audience declares its key.
            serves = (
                entry.prefs_reader
                and spec is not None
                and spec.owner == module.name
                and module.name in AUDIENCE_ADDONS.get(decl.client, ())
            )
            if not entry.declared_by(module.name) and not serves:
                raise RealmSyncError(f"{label}: client_keys: {decl.client} {entry.refusal()}")
            if spec is None:
                raise RealmSyncError(
                    f"{label}: client_keys: {decl.client} is not a client the sync manages"
                )
            if spec.kind == "public":
                raise RealmSyncError(
                    f"{label}: client_keys: {decl.client} is a public client without credentials"
                )
            if spec.kind == "bearer" and not entry.prefs_reader:
                raise RealmSyncError(
                    f"{label}: client_keys: {decl.client} is bearer-only and never signs in"
                )
            keys, refused = None, False
            if module.folder is not None:
                try:
                    keys = ck.read_jwks(module.folder, decl.jwks_file, f"{label}, {decl.client}")
                except Exception as exc:
                    # Whatever the fault: the file counts as no key.
                    reason = (
                        str(exc)
                        if isinstance(exc, ck.ClientKeyError)
                        else f"{label}, {decl.client}: {decl.jwks_file} cannot be read"
                    )
                    refused = True
                    warnings.append(
                        f"{reason}; the file is not used and {decl.client} counts as having no key"
                    )
            if keys is None and not refused:
                notes.append(
                    f"{label}: no key file {decl.jwks_file} for {decl.client}; it cannot sign "
                    "in until the module writes its public keys there"
                )
            spec.key_refused = refused
            if entry.prefs_reader:
                # Registered only with the pairing (`_set_up_prefs_reader`): the client
                # stays bearer-only without it.
                readers[decl.client] = (module.name, decl.jwks_file, keys)
                continue
            spec.authenticator = "client-jwt"
            spec.key_file = decl.jwks_file
            spec.jwks = keys or []
            spec.key_missing = keys is None
    return readers


# ─────────────────────────────────────────────────────────────────────────
# audit
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Change:
    kind: str
    name: str
    action: str
    operation: str
    event: str = "config_changed"
    effect: str = "write"


def new_correlation_id() -> str:
    """A UUIDv7 (RFC 9562): 48 bits of Unix time in milliseconds, version, variant and
    74 random bits, as V-07 asks for a correlation id a writer creates itself."""
    millis = time.time_ns() // 1_000_000 & ((1 << 48) - 1)
    rand = int.from_bytes(os.urandom(10), "big")
    value = (
        millis << 80 | 0x7 << 76 | (rand >> 68 & 0xFFF) << 64 | 0b10 << 62 | rand & ((1 << 62) - 1)
    )
    return str(uuid.UUID(int=value))


def _now_iso(now: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


# The audit source of papaia-ctl's own outbox (lib/audit.py HOST_SOURCES).
HOST_SOURCE = "papaia-ctl"


def _host_account() -> str:
    """The host account that runs papaia-ctl, as the subject of the audit rows."""
    uid = os.geteuid()
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = ""
    return f"host:{name if _HOST_ACCOUNT_RE.match(name) else f'uid-{uid}'}"


def seq_path(outbox: Path) -> Path:
    """The counter of `source_seq` next to the outbox; it outlives a drained outbox."""
    return outbox.with_name(f"{outbox.stem}.seq")


# Rows this process appended to an outbox (any AuditLog): lib.cli.main delivers
# papaia-ctl's outbox at the end of a command that wrote one (lib/audit_delivery.py).
ROWS_APPENDED = 0


class AuditLog:
    """`papaia.audit/1` rows of the realm sync, appended to the core's audit outbox (one
    JSON line each, the submission form: `source`, `seq` and `prev_hash` are assigned by
    papaia-audit) with one correlation id per run.

    `source_seq` is gapless per source. Its counter lives in a file of its own, so it
    does not restart when the outbox has been delivered and emptied. The counter file is
    locked (flock) from construction to `close()`: a second papaia-ctl run waits, and
    two runs never append at the same time or reuse a number.

    `folder` and `owner`: a root run in a configuration directory of another account
    (lib/pairing_approval.py) passes a descriptor of the outbox's folder and the owner of
    the configuration directory; the outbox and its counter are then opened relative to
    that descriptor and a new one is handed to that owner (lib/config_owner.py)."""

    def __init__(
        self,
        path: Path,
        correlation_id: str,
        *,
        host_account: str | None = None,
        writer: str = "papaia-ctl/realm-sync",
        folder: int | None = None,
        owner: tuple[int, int] | None = None,
    ) -> None:
        if (folder is None) != (owner is None):
            raise ValueError("folder and owner go together")
        self.path = path
        self.correlation_id = correlation_id
        self.host_account = host_account or _host_account()
        self.writer = writer
        # realm-sync -> realm_sync.<operation>, service-account -> service_account.<...>
        self.operation_prefix = writer.rsplit("/", 1)[-1].replace("-", "_")
        self._folder = folder
        self._owner = owner
        self._fd: int | None = None
        if folder is None:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._fd = self._open(seq_path(path), os.O_RDWR | os.O_CREAT)
        try:
            os.fchmod(self._fd, 0o600)
            self._lock()
            self._seq = max(self._stored_seq(), self._outbox_seq())
            # Pre-flight: an outbox that cannot be appended to stops the run before the
            # first change, so no change is made that could not be audited.
            os.close(self._open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND))
        except BaseException:
            self.close()
            raise

    @property
    def last_seq(self) -> int:
        """The `source_seq` of the last row written (or found) by this log."""
        return self._seq

    def _open(self, path: Path, flags: int) -> int:
        if self._folder is None:
            return os.open(path, flags | os.O_NOFOLLOW, 0o600)
        try:
            return config_owner.open_file(self._folder, path.name, flags, self._owner, path)
        except config_owner.OwnerError as exc:
            raise RealmSyncError(str(exc)) from None

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)  # releases the lock
            self._fd = None

    def _lock(self) -> None:
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RealmSyncError(
                        f"another papaia-ctl run holds {seq_path(self.path)}; "
                        "run again when it has finished"
                    ) from None
                time.sleep(0.1)

    def _stored_seq(self) -> int:
        raw = os.pread(self._fd, 32, 0).decode("ascii", "replace").strip()
        if not raw:
            return 0
        if not raw.isdigit():
            raise RealmSyncError(f"{seq_path(self.path)} is not a sequence counter")
        return int(raw)

    def _outbox_seq(self) -> int:
        """The last `source_seq` still in the outbox: covers a run that stopped between
        appending a row and storing the counter."""
        try:
            fd = self._open(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return 0
        with os.fdopen(fd, "rb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            size = os.fstat(fh.fileno()).st_size
            fh.seek(max(0, size - 65536))
            lines = [line for line in fh.read().splitlines() if line.strip()]
        if not lines:
            return 0
        try:
            return int(json.loads(lines[-1])["source_seq"])
        except (ValueError, KeyError, TypeError):
            raise RealmSyncError(f"{self.path}: the last line is not an audit row") from None

    def next_seq(self) -> int:
        return self._seq + 1

    def write(
        self,
        change: Change,
        result: str,
        error_code: str | None = None,
        *,
        master: bool = False,
        host: bool = False,
        detail: dict | None = None,
    ) -> None:
        """One row. `master`: the write was made with the master admin (creating or
        realigning the sync account), not with the sync account. `host`: the host account
        acted alone, without any identity of the realm and with no token (the platform halt,
        or a file write in the configuration directory). `detail`: counters, hashes or values
        the event's schema allows (papaia.audit/1 `detail`), never content.

        An `operation` of the host account names papaia-ctl as the service that acted and
        a catalog entry of its own (`papaia-ctl.<component>`): papaia.audit/1 requires
        identity_kind, azp and catalog_id of every operation."""
        host_operation = host and change.event == "operation"
        self.append({
            "role": "caller",
            "sub": self.host_account,
            "identity_kind": "service" if host_operation else
                             None if master or host else "service",
            "service_account": HOST_SOURCE if host_operation else
                               None if master or host else SYNC_CLIENT,
            "azp": HOST_SOURCE if host_operation else
                   None if host else "admin-cli" if master else SYNC_CLIENT,
            "aud": None,
            "origin_azp": None,
            "origin_source": None,
            "origin_asserted_by": None,
            "context": None,
            "catalog_id": f"{HOST_SOURCE}.{self.operation_prefix}" if host_operation else None,
            "operation": f"{self.operation_prefix}.{change.operation}",
            "effect": change.effect,
            "object_ref": {"type": change.kind.replace("-", "_"), "id": change.name},
            "data_class": None,
            "result": result,
            "error_code": error_code,
            "client_ip": None,
            "detail": dict(detail) if detail else None,
            "event": change.event,
        })

    def append(self, fields: dict) -> None:
        """One row of the caller's own shape: `fields` holds everything but `format`,
        `time`, `source_seq`, `correlation_id` and `writer`, which this log sets."""
        if self._fd is None:
            raise RealmSyncError("the audit log is closed")
        now = time.time()
        stamp = (
            time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"
        )
        row = {
            "format": "papaia.audit/1",
            "time": stamp,
            "source_seq": self._seq + 1,
            "correlation_id": self.correlation_id,
            "writer": self.writer,
            **fields,
        }
        self._commit(row)

    def append_row(self, row: dict) -> int:
        """A finished row of another writer of this source (the rows of another node's
        outbox, lib/audit_nodes.py): its `source_seq` is replaced by the next number of
        this log and nothing else changes. Returns that number."""
        if self._fd is None:
            raise RealmSyncError("the audit log is closed")
        self._commit({**row, "source_seq": self._seq + 1})
        return self._seq

    def _commit(self, row: dict) -> None:
        """Append `row` (its source_seq is the next one), then store the counter."""
        fd = self._open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._seq += 1
        os.ftruncate(self._fd, 0)
        os.pwrite(self._fd, f"{self._seq}\n".encode("ascii"), 0)
        os.fsync(self._fd)
        global ROWS_APPENDED
        ROWS_APPENDED += 1


def audit_path(config_dir: Path) -> Path:
    return config_dir / "audit" / "outbox" / "papaia-ctl.jsonl"


class _Actions:
    """Deviations found; with `apply` each is corrected and leaves one audit row:
    `result: error` with `http_<status>` when Keycloak refuses it, or `transport` when the
    call fails on the way (Keycloak may have applied it). The outbox is checked before the
    first write (AuditLog); if a row still cannot be written after Keycloak applied the
    change, the run stops and reports a failed sync."""

    def __init__(self, call, apply: bool, audit: AuditLog | None, *, master: bool = False):
        self.call, self.apply, self.audit, self.master = call, apply, audit, master
        self.changes: list[Change] = []
        self.skipped: list[Change] = []

    def do(self, change: Change, method: str, path: str, body: object = None) -> None:
        self.changes.append(change)
        prefix = "  " if self.apply else "fail: "
        print(f"{prefix}{change.kind} {change.name}: {change.action}", flush=True)
        if not self.apply:
            return
        try:
            self.call(method, path, body)
        except urllib.error.HTTPError as exc:
            self._audit(change, "error", f"http_{exc.code}")
            raise
        except Exception:
            self._audit(change, "error", "transport")
            raise
        self._audit(change, "allowed")

    def _audit(self, change: Change, result: str, error_code: str | None = None) -> None:
        if self.audit:
            self.audit.write(change, result, error_code, master=self.master)

    def report(self, change: Change) -> None:
        """A deviation the sync does not correct: `--check` reports it, a sync stops."""
        self.changes.append(change)
        print(f"fail: {change.kind} {change.name}: {change.action}", flush=True)
        if self.apply:
            raise RealmSyncError(f"{change.kind} {change.name}: {change.action}")

    def skip(self, change: Change, reason: str) -> None:
        """A correction that cannot be addressed (an object Keycloak does not know): no
        call is made; `--check` keeps reporting it and the sync ends incomplete."""
        self.skipped.append(change)
        print(f"  note: {change.kind} {change.name}: {change.action} skipped, {reason}", flush=True)

    def by_id(self, change: Change, method: str, base: str, ref: str | None, what: str) -> None:
        """`do` on `base/<ref>`, where `ref` is the id of `what` and may not resolve."""
        if ref is None and self.apply:
            self.skip(change, f"{what} does not exist")
            return
        self.do(change, method, f"{base}/{ref}")


# ─────────────────────────────────────────────────────────────────────────
# Admin API and the sync account
# ─────────────────────────────────────────────────────────────────────────


class AdminApi:
    """The `papaia` realm's Admin REST API with one bearer token."""

    def __init__(self, base_url: str, ctx, token: str) -> None:
        self.base_url, self.ctx, self.token = base_url, ctx, token

    def call(self, method: str, path: str, body: object = None):
        req = urllib.request.Request(
            f"{self.base_url}/admin/realms/{kcs._REALM}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15, context=self.ctx) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None


def _client_credentials(base_url: str, ctx, secret: str) -> str:
    form = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "client_id": SYNC_CLIENT, "client_secret": secret}
    ).encode()
    req = urllib.request.Request(
        f"{base_url}/realms/{kcs._REALM}/protocol/openid-connect/token", data=form, method="POST"
    )
    with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
        return json.loads(resp.read())["access_token"]


def _names(roles: list[dict]) -> str:
    return ", ".join(sorted(r["name"] for r in roles))


def align_sync_account(
    call,
    secret: str | None,
    *,
    apply: bool,
    audit: AuditLog | None = None,
    reset_secret: bool = False,
    skipped: list[Change] | None = None,
) -> list[Change]:
    """Compare the sync account with its target through the master admin's `call`: a
    confidential client with a service account, no full scope and no client scopes but
    Keycloak's own `service_account`, which maps no role; its user is in no group and
    holds exactly SYNC_RIGHTS of realm-management (and the realm's default roles), and
    exactly SYNC_RIGHTS are in its token scope. With `apply`, create the account or
    correct each deviation (`reset_secret` also writes `secret`); corrections that name a
    client scope Keycloak does not list are skipped and appended to `skipped`.

    First, before any write: the composites of these target roles must reach no
    realm-management role beyond SYNC_RIGHTS. That is a realm-wide role definition the
    sync does not change; `--check` reports it, `realm sync` stops without a write."""
    act = _Actions(call, apply, audit, master=True)
    rm = call("GET", "/clients?clientId=realm-management")[0]["id"]
    default_roles = f"default-roles-{kcs._REALM}"
    target = [call("GET", f"/roles/{urllib.parse.quote(default_roles)}")]
    target += [call("GET", f"/clients/{rm}/roles/{r}") for r in SYNC_RIGHTS]
    beyond = sorted(name for container, name in _reached(call, target) if container == rm)
    beyond = [name for name in beyond if name not in SYNC_RIGHTS]
    if beyond:
        act.report(
            Change(
                "client",
                SYNC_CLIENT,
                "a composite of its rights reaches realm-management roles beyond them: "
                + ", ".join(beyond),
                "check_sync_rights",
            )
        )
    rep = ClientSpec(SYNC_CLIENT, "papaia", "exchange-only", False).representation()
    rep.update(serviceAccountsEnabled=True, clientAuthenticatorType="client-secret")
    found = call("GET", f"/clients?clientId={SYNC_CLIENT}")
    if not found:
        body = dict(rep, secret=secret, defaultClientScopes=[], optionalClientScopes=[])
        act.do(
            Change("client", SYNC_CLIENT, "created", "create_sync_account"),
            "POST",
            "/clients",
            body,
        )
        if not apply:
            return act.changes
        found = call("GET", f"/clients?clientId={SYNC_CLIENT}")
    current = {k: v for k, v in found[0].items() if k != "secret"}
    uid = current["id"]

    drift = sorted(
        k for k, v in rep.items() if k not in ("attributes", "clientId") and current.get(k) != v
    )
    attributes = dict(current.get("attributes") or {})
    drift += sorted(k for k, v in rep["attributes"].items() if attributes.get(k) != v)
    if drift or reset_secret:
        attributes.update(rep["attributes"])
        body = {k: v for k, v in rep.items() if k != "clientId"}
        body["attributes"] = attributes
        what = [f"settings corrected ({', '.join(drift)})"] if drift else []
        if reset_secret:
            body["secret"] = secret
            what.append("secret realigned with the .env")
        act.do(
            Change("client", SYNC_CLIENT, "; ".join(what), "align_sync_account"),
            "PUT",
            f"/clients/{uid}",
            body,
        )
        if not apply and "serviceAccountsEnabled" in drift:
            return act.changes
    scope_ids = {s["name"]: s["id"] for s in call("GET", "/client-scopes") or []}
    for kind in ("default", "optional"):
        have = set(current.get(f"{kind}ClientScopes") or [])
        # Keycloak gives every service-account client its `service_account` scope (client
        # id and address claims, no roles) and puts it back when it is removed.
        for name in sorted(have - {"service_account"}):
            act.by_id(
                Change(
                    "client",
                    SYNC_CLIENT,
                    f"{kind} scope {name} removed",
                    "align_sync_account",
                    effect="delete",
                ),
                "DELETE",
                f"/clients/{uid}/{kind}-client-scopes",
                scope_ids.get(name),
                f"client scope {name}",
            )

    if "service_account" in scope_ids:
        # Its role mappings feed the account's token scope like its own scope mappings.
        base = f"/client-scopes/{scope_ids['service_account']}/scope-mappings"
        _strip_mappings(act, "client-scope", "service_account", "its scope mappings", base)

    user = call("GET", f"/clients/{uid}/service-account-user")["id"]
    # A group would give the account roles beside its own role mappings.
    for group in call("GET", f"/users/{user}/groups") or []:
        act.do(
            Change(
                "client",
                SYNC_CLIENT,
                f"left group {group.get('path') or group.get('name')}",
                "revoke_sync_rights",
                effect="delete",
            ),
            "DELETE",
            f"/users/{user}/groups/{group['id']}",
        )
    for label, base, allowed_realm in (
        ("rights", f"/users/{user}/role-mappings", {default_roles}),
        ("token scope", f"/clients/{uid}/scope-mappings", set()),
    ):
        mappings = call("GET", base) or {}
        extra = [r for r in mappings.get("realmMappings") or [] if r["name"] not in allowed_realm]
        if extra:
            act.do(
                Change(
                    "client",
                    SYNC_CLIENT,
                    f"realm roles out of its {label}: {_names(extra)}",
                    "revoke_sync_rights",
                    effect="delete",
                ),
                "DELETE",
                f"{base}/realm",
                extra,
            )
        held: set[str] = set()
        for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
            roles = entry.get("mappings") or []
            keep = set(SYNC_RIGHTS) if entry.get("id") == rm else set()
            held |= {r["name"] for r in roles} & keep
            extra = [r for r in roles if r["name"] not in keep]
            if extra:
                act.do(
                    Change(
                        "client",
                        SYNC_CLIENT,
                        f"{client_id} roles out of its {label}: {_names(extra)}",
                        "revoke_sync_rights",
                        effect="delete",
                    ),
                    "DELETE",
                    f"{base}/clients/{entry['id']}",
                    extra,
                )
        missing = [r for r in SYNC_RIGHTS if r not in held]
        if missing:
            reps = [call("GET", f"/clients/{rm}/roles/{r}") for r in missing] if apply else []
            act.do(
                Change(
                    "client",
                    SYNC_CLIENT,
                    f"realm-management roles added to its {label}: {', '.join(missing)}",
                    "grant_sync_rights",
                ),
                "POST",
                f"{base}/clients/{rm}",
                reps,
            )
    if skipped is not None:
        skipped.extend(act.skipped)
    return act.changes


def _strip_mappings(act: _Actions, kind: str, name: str, label: str, base: str) -> None:
    """Remove every role scope mapping under `base`: one change per role container."""
    mappings = act.call("GET", base) or {}
    realm_roles = mappings.get("realmMappings") or []
    if realm_roles:
        act.do(
            Change(
                kind,
                name,
                f"realm roles out of {label}: {_names(realm_roles)}",
                "remove_scope_role",
                effect="delete",
            ),
            "DELETE",
            f"{base}/realm",
            realm_roles,
        )
    for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
        roles = entry.get("mappings") or []
        if roles:
            act.do(
                Change(
                    kind,
                    name,
                    f"{client_id} roles out of {label}: {_names(roles)}",
                    "remove_scope_role",
                    effect="delete",
                ),
                "DELETE",
                f"{base}/clients/{entry['id']}",
                roles,
            )


def _reached(call, roles: list[dict]) -> set[tuple[str, str]]:
    """The client roles (container id, name) that `roles` bring in through their
    composites, transitively; the roles themselves are not included."""
    reached: set[tuple[str, str]] = set()
    seen: set[str] = set()
    todo = [r for r in roles if r.get("composite")]
    while todo:
        role = todo.pop()
        if role["id"] in seen:
            continue
        seen.add(role["id"])
        for inner in call("GET", f"/roles-by-id/{role['id']}/composites") or []:
            if inner.get("clientRole"):
                reached.add((inner.get("containerId"), inner["name"]))
            if inner.get("composite"):
                todo.append(inner)
    return reached


def sync_account_token(
    base_url: str,
    ctx,
    admin_password: str,
    secret: str,
    audit: AuditLog | None = None,
    *,
    apply: bool = True,
) -> tuple[str | None, list[Change], list[Change]]:
    """Check the sync account with the master admin on every run, then sign in with it.
    With `apply`, the account is created or realigned (also its secret, when its own
    sign-in is refused). Without `apply` (`--check`) nothing is written: the token is
    None when the account cannot sign in. Returns the token, the deviations found and
    the corrections skipped because a client scope they name does not resolve."""
    master = AdminApi(base_url, ctx, kcs._get_admin_token(base_url, ctx, admin_password)).call
    skipped: list[Change] = []
    changes = align_sync_account(master, secret, apply=apply, audit=audit, skipped=skipped)
    try:
        return _client_credentials(base_url, ctx, secret), changes, skipped
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 401):
            raise
    if not apply:
        refused = Change(
            "client", SYNC_CLIENT, "sign-in refused with the secret of the .env", "sign_in"
        )
        print(f"fail: client {SYNC_CLIENT}: {refused.action}", flush=True)
        return None, [*changes, refused], skipped
    changes += align_sync_account(
        master, secret, apply=True, audit=audit, reset_secret=True, skipped=skipped
    )
    return _client_credentials(base_url, ctx, secret), changes, skipped


def sync_token(
    base_url: str, ctx, admin_password: str, secret: str, audit: AuditLog | None = None
) -> str:
    """An access token of the sync account, which is created or realigned first."""
    token, _, _ = sync_account_token(base_url, ctx, admin_password, secret, audit, apply=True)
    if token is None:
        raise RealmSyncError(f"{SYNC_CLIENT} cannot sign in")
    return token


# ─────────────────────────────────────────────────────────────────────────
# reconcile
# ─────────────────────────────────────────────────────────────────────────

_SCOPE_ATTRIBUTES = {
    MANAGED: "true",
    "include.in.token.scope": "true",
    "display.on.consent.screen": "false",
}
_AUDIENCE_MAPPERS = frozenset({"oidc-audience-mapper", "oidc-audience-resolve-mapper"})
# What a claim mapper of an exchange scope writes, for the change the sync reports.
_CLAIM_TEXTS = {"roles": "the realm roles of the token scope", "groups": "the person's groups",
                "papaia-memory-groups": "the person's groups"}

_IN_TOKENS = {
    "access.token.claim": "true",
    "id.token.claim": "true",
    "introspection.token.claim": "true",
    "userinfo.token.claim": "true",
}
# The shared person claims (security 1.2 "Gemeinsame Claims") of the scope `papaia-person`,
# as (name, mapper, config); Keycloak sets `sid`, `iat` and `exp` itself. `sub` and
# `auth_time` are the mappers of Keycloak's `basic` scope, which a client with only this
# default scope does not have. `roles` shows only the realm roles of the token scope.
# A group id claim (`group_ids`) has no mapper in Keycloak 26.7.0 and is not set here.
PERSON_MAPPERS = (
    ("sub", "oidc-sub-mapper", {"access.token.claim": "true", "introspection.token.claim": "true"}),
    (
        "auth_time",
        "oidc-usersessionmodel-note-mapper",
        {
            **_IN_TOKENS,
            "user.session.note": "AUTH_TIME",
            "claim.name": "auth_time",
            "jsonType.label": "long",
        },
    ),
    (
        "person_id",
        "oidc-usermodel-property-mapper",
        {
            **_IN_TOKENS,
            "user.attribute": "id",
            "claim.name": "person_id",
            "jsonType.label": "String",
        },
    ),
    (
        "roles",
        "oidc-usermodel-realm-role-mapper",
        {**_IN_TOKENS, "claim.name": "roles", "multivalued": "true", "jsonType.label": "String"},
    ),
    (
        "groups",
        "oidc-group-membership-mapper",
        # Keycloak 26.7.0 writes `multivalued` into this mapper's configuration on the
        # first token it maps; without it here every run after a sign-in would replace it.
        {**_IN_TOKENS, "claim.name": "groups", "full.path": "true", "multivalued": "true"},
    ),
    (
        "email",
        "oidc-usermodel-attribute-mapper",
        {
            **_IN_TOKENS,
            "user.attribute": "email",
            "claim.name": "email",
            "jsonType.label": "String",
        },
    ),
    (
        "email verified",
        "oidc-usermodel-property-mapper",
        {
            **_IN_TOKENS,
            "user.attribute": "emailVerified",
            "claim.name": "email_verified",
            "jsonType.label": "boolean",
        },
    ),
)


def _person_mappers() -> list[dict]:
    return [
        {"name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": dict(config)}
        for name, kind, config in PERSON_MAPPERS
    ]


def _person_id_mapper() -> dict:
    return {**PERSON_ID_MAPPER, "config": dict(PERSON_ID_MAPPER["config"])}


def _same_mapper(mapper: dict, wanted: dict) -> bool:
    """Exactly the wanted mapper: name, type and the whole configuration."""
    return (
        all(mapper.get(k) == wanted[k] for k in ("name", "protocolMapper"))
        and (mapper.get("config") or {}) == wanted["config"]
    )


def _assigned_per_client(scope_name: str) -> bool:
    """A scope that carries a right, by the form of its name (`_Reconciler._taken_back`
    says which of them the sync removes)."""
    return (
        scope_name == OFFLINE or is_exchange_scope(scope_name) or dc.is_decision_scope(scope_name)
    )


def _exchange_event(scope_name: str) -> str:
    return (
        "exchange_right_changed"
        if _assigned_per_client(scope_name)
        else "config_changed"
    )


def _scope_removed(kind: str, name: str, exchange: bool) -> str:
    """The action of removing a scope from a client; an `aud-*` default scope of an
    exchange client is named as what it is (security 1.2, ISB-G2.3)."""
    if kind == "default" and exchange and is_exchange_scope(name):
        return f"default scope {name} removed (an exchange client holds no aud-* default scope)"
    return f"{kind} scope {name} removed"


def _audience_mapper(audience: str) -> dict:
    return {
        "name": "audience",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": audience,
            "access.token.claim": "true",
            "id.token.claim": "false",
            "introspection.token.claim": "true",
        },
    }


def _mapper_matches(mapper: dict, audience: str) -> bool:
    wanted = _audience_mapper(audience)
    config = mapper.get("config") or {}
    return mapper.get("protocolMapper") == wanted["protocolMapper"] and all(
        config.get(k) == v for k, v in wanted["config"].items()
    )


def _shared_person_mapper(name: str) -> dict:
    """The mapper `name` of the shared person claims, as an exchange scope carries it."""
    mapper = _named(_person_mappers(), name)
    assert mapper is not None
    return mapper


def _exchange_roles_mapper() -> dict:
    """The `roles` mapper every exchange scope carries: the realm roles of the token scope
    as the flat claim `roles`."""
    return _shared_person_mapper("roles")


def _exchange_groups_mapper() -> dict:
    """The `groups` mapper of the exchange scopes of GROUP_AUDIENCES: that of the shared
    person claims (full paths), in access token and introspection only. The ID token and
    userinfo are the asking client's own: it gets no group there from a scope it asks for."""
    mapper = _shared_person_mapper("groups")
    mapper["config"].update({"id.token.claim": "false", "userinfo.token.claim": "false"})
    return mapper


def _exchange_claim_mappers(audience: str) -> list[dict]:
    """The claims of the person the scope `aud-<audience>` adds: the flat `roles` of the
    token scope and, for Studio's audiences and the search server of `rag`
    (GROUP_AUDIENCES) and the memory, the groups."""
    claims = [_exchange_roles_mapper()]
    if audience in GROUP_AUDIENCES:
        claims.append(_exchange_groups_mapper())
    if audience == memory_profile.AUDIENCE:
        # Under a claim of its own, and only in the token made for papaia-memory alone.
        claims.append(memory_profile.groups_mapper(access=True))
    return claims


def _exchange_mappers(audience: str) -> list[dict]:
    """The mappers of the scope `aud-<audience>`: its audience mapper and its claims."""
    return [_audience_mapper(audience), *_exchange_claim_mappers(audience)]


def _adds_audience(mapper: dict) -> bool:
    """A client-level mapper that puts an audience into the token: the audience mappers
    and any mapper writing the `aud` claim. Audiences come only from `aud-*` scopes."""
    config = mapper.get("config") or {}
    return mapper.get("protocolMapper") in _AUDIENCE_MAPPERS or config.get("claim.name") == "aud"


def _own_resolve_mapper(scope_name: str, mapper: dict) -> bool:
    """Keycloak's audience resolve mapper of the `roles` scope: it adds the clients whose
    client roles are in the token, and no client role reaches a managed client's token
    scope (role scope, scope mappings and its own roles are checked)."""
    return scope_name == "roles" and mapper.get("protocolMapper") == "oidc-audience-resolve-mapper"


# Mappers that put a role into the token whatever the token scope says.
_ROLE_MAPPERS = frozenset({"oidc-hardcoded-role-mapper", "oidc-role-name-mapper"})
# Keycloak's own role mappers (those of the `roles` scope) only show the roles already in
# the token scope; they may write `roles`, `realm_access` or `resource_access`.
_SCOPED_ROLE_MAPPERS = frozenset(
    {"oidc-usermodel-realm-role-mapper", "oidc-usermodel-client-role-mapper"}
)
_ROLE_CLAIMS = ("realm_access", "resource_access", "roles")


def _adds_role(mapper: dict) -> bool:
    """A mapper that can put a role into the token beyond the token scope: a hardcoded
    role, a renamed role, a script, or any other mapper writing a role claim."""
    kind = mapper.get("protocolMapper") or ""
    if kind in _ROLE_MAPPERS or kind.startswith("script-"):
        return True
    if kind in _SCOPED_ROLE_MAPPERS:
        return False
    claim = str((mapper.get("config") or {}).get("claim.name") or "")
    return any(claim == c or claim.startswith(f"{c}.") for c in _ROLE_CLAIMS)


def _is_managed(role: dict | None) -> bool:
    value = ((role or {}).get("attributes") or {}).get(MANAGED)
    return value == "true" or value == ["true"]


# Shared with the role sync, which marks the members of papaia-admin the realm template
# names (the same attribute, so neither re-adds a role the other marked).
_admin_marked = kcs.admin_marked
_with_admin_mark = kcs.with_admin_mark


class _Reconciler(_Actions):
    def __init__(
        self,
        call,
        plan: Plan,
        apply: bool,
        audit: AuditLog | None,
        *,
        keys: sak.KeyStore | None = None,
        master=None,
    ) -> None:
        super().__init__(call, apply, audit)
        self.plan = plan
        self.keys = keys
        # The master admin: only it may change a service-account user's role mappings
        # and groups and the realm's event settings (the sync account gets HTTP 403).
        self.master = _Actions(master, apply, audit, master=True) if master else None
        self.role_info: dict[str, dict] = {}
        self.client_names: dict[str, str] = {}
        # The configured hosts of the hardening step, with the addresses add-ons declare.
        self.hardening = rh.with_declared(plan.hardening, plan.client_addresses)
        self._expanded: dict[str, tuple[set[str], set[str]]] = {}
        self._scope_maps: dict[str, set[str]] = {}
        self._noted: set[str] = set()
        self._accounts = [s for s in plan.clients.values() if s.service_account]
        if self._accounts and (keys is None or master is None):
            raise RealmSyncError("service accounts need the key folder and the master admin")

    def _note(self, text: str) -> None:
        if text not in self._noted:
            self._noted.add(text)
            print(f"  note: {text}", flush=True)

    def _scopes(self) -> dict[str, dict]:
        return {s["name"]: s for s in self.call("GET", "/client-scopes") or []}

    def _clients(self) -> dict[str, dict]:
        # GET /clients carries the secrets of confidential clients; they are dropped here.
        clients = self.call("GET", "/clients") or []
        return {c["clientId"]: {k: v for k, v in c.items() if k != "secret"} for c in clients}

    def _roles(self) -> dict[str, dict]:
        return {r["name"]: r for r in self.call("GET", "/roles?briefRepresentation=false") or []}

    def run(self) -> list[Change]:
        self.realm_settings()
        self.roles()
        self.exchange_scopes()
        self.exchange_scope_roles()
        self.decision_scopes()
        self.realm_defaults()
        self.shared_scopes()
        self.person_scope()
        scopes = self._scopes()
        clients = self._clients()
        self.client_names = {c["id"]: client_id for client_id, c in clients.items()}
        if self.withheld_clients(clients) and self.apply:
            clients = self._clients()
        self.prefs_reader_policies()
        for client_id in sorted(self.plan.clients):
            self.client(self.plan.clients[client_id], clients.get(client_id), scopes)
        self.exchange_elsewhere(clients, scopes)
        self.template_exchange(clients, scopes)
        self.undeclared_accounts(clients)
        self.never_audience()
        self.chat_relay_mapper(clients)
        self.chat_memory_mappers(clients)
        self.chain_holder_mark()
        self.chat_relay_mark()
        self.prefs_reader_marks()
        # Policies before stale scopes: a policy may only name a scope that exists.
        self.client_policies()
        self.stale_exchange_scopes()
        self.stale_decision_scopes()
        # Fresh: an update names all attributes, and `client` may just have changed some.
        self.harden_clients(self._clients() if self.apply else clients)
        # Last: the policy refuses an update of a managed client without PKCE S256, which
        # the steps above give every managed client first.
        self.client_policy()
        for client_id, client in sorted(clients.items()):
            attributes = client.get("attributes") or {}
            managed = attributes.get(MANAGED) == "true"
            if (
                managed
                and client_id not in self.plan.clients
                and client_id != SYNC_CLIENT
                and attributes.get(KIND) != SERVICE_ACCOUNT
            ):
                if client_id in self.plan.retired:
                    self.do(
                        Change(
                            "client",
                            client_id,
                            "removed, nothing needs it any more",
                            "delete_client",
                            "exchange_right_changed",
                            effect="delete",
                        ),
                        "DELETE",
                        f"/clients/{client['id']}",
                    )
                    continue
                if attributes.get(OWNER) in self.plan.uninstalled:
                    self.do(
                        Change(
                            "client",
                            client_id,
                            "removed, its module was uninstalled",
                            "delete_client",
                            effect="delete",
                        ),
                        "DELETE",
                        f"/clients/{client['id']}",
                    )
                    continue
                if self._is_withheld(client_id, client):
                    continue
                print(
                    f"WARNING: managed client {client_id} has no declaration any more; it is "
                    "left in place. Remove it in the admin console once its module is gone.",
                    file=sys.stderr,
                    flush=True,
                )
        if self.master:
            self.account_users()
            self.login_events()
            self.changes += self.master.changes
            self.skipped += self.master.skipped
        return self.changes

    # realm hardening -------------------------------------------------------
    def realm_settings(self) -> None:
        live = self.call("GET", "") or {}
        settings = self.plan.hardening.settings
        want = settings.realm()
        drift = sorted(k for k, v in want.items() if live.get(k) != v)
        if drift:
            self.do(
                Change(
                    "realm", kcs._REALM, f"settings corrected ({', '.join(drift)})", "update_realm"
                ),
                "PUT",
                "",
                {k: want[k] for k in drift},
            )
        shown = {**live, **want} if self.apply else live
        print(f"  {rh.describe(shown, settings.profile)}", flush=True)

    def harden_clients(self, clients: dict[str, dict]) -> None:
        """No password grant and no implicit flow at any client, PKCE S256 at public
        ones, redirect URIs and web origins only of the configured hosts. Managed
        clients have their switches from `client`; here only their URIs are checked."""
        for client_id, client in sorted(clients.items()):
            if client_id == SYNC_CLIENT:
                continue
            body, drift = rh.harden_client(
                client, self.hardening, uris_only=client_id in self.plan.clients
            )
            if body:
                self.do(
                    Change("client", client_id, f"hardened ({', '.join(drift)})", "harden_client"),
                    "PUT",
                    f"/clients/{client['id']}",
                    body,
                )

    def client_policy(self) -> None:
        """The profile and the policy `papaia-hardening`; the realm's other client
        profiles and policies are kept as they are."""
        for kind, one, want in (
            ("profiles", "profile", rh.client_profile()),
            ("policies", "policy", rh.client_policy()),
        ):
            path = f"/client-policies/{kind}"
            have = (self.call("GET", path) or {}).get(kind) or []
            current = next((p for p in have if p.get("name") == want["name"]), None)
            if rh.same(current, want):
                continue
            others = [p for p in have if p.get("name") != want["name"]]
            self.do(
                Change(
                    "realm",
                    kcs._REALM,
                    f"client {one} {want['name']} set",
                    f"set_client_{one}",
                ),
                "PUT",
                path,
                {kind: [*others, want]},
            )

    # roles ----------------------------------------------------------------
    def roles(self) -> None:
        self.role_info = self._roles()
        existing = set(self.role_info)
        changed = False
        for name in sorted(self.plan.roles):
            if name in existing:
                continue
            owner = self.plan.roles[name]
            rep = {
                "name": name,
                "description": f"{_owner_value(owner)} role",
                "attributes": {MANAGED: ["true"], OWNER: [_owner_value(owner)]},
            }
            self.do(Change("role", name, "created", "create_role"), "POST", "/roles", rep)
            changed = True
        members: dict[str, dict] = {}
        admin = urllib.parse.quote(ADMIN_ROLE)
        if ADMIN_ROLE in existing:
            members = {
                r["name"]: r for r in self.call("GET", f"/roles/{admin}/composites/realm") or []
            }
        for name in sorted(self.plan.admin_members):
            # Read from the full role list: a composite's member list may come brief.
            info = self.role_info.get(name)
            if name in members:
                if not _admin_marked(info):
                    # Already a member (an installation from before the marker, or added
                    # back by hand after a marker was cleared): recorded, kept.
                    self._admin_mark(name, info, True)
                    changed = True
                continue
            if _admin_marked(info):
                self._note(
                    f"{name} was taken out of {ADMIN_ROLE} by hand; the realm sync leaves "
                    f"it out (add it back in Keycloak to make it a member again)"
                )
                continue
            rep = self.call("GET", f"/roles/{urllib.parse.quote(name)}") if self.apply else None
            self.do(
                Change("role", ADMIN_ROLE, f"{name} added to the composite", "add_composite"),
                "POST",
                f"/roles/{admin}/composites",
                [rep],
            )
            self._admin_mark(name, rep, True)
            changed = True
        for name in sorted(members):
            stale_admin = (
                name.endswith("-admin")
                and name not in self.plan.admin_members
                and _is_managed(self.role_info.get(name))
            )
            if name in NOT_IN_ADMIN or stale_admin:
                self.do(
                    Change(
                        "role",
                        ADMIN_ROLE,
                        f"{name} removed from the composite",
                        "remove_composite",
                        effect="delete",
                    ),
                    "DELETE",
                    f"/roles/{admin}/composites",
                    [members[name]],
                )
                if _admin_marked(self.role_info.get(name)):
                    # The sync took it out, not an operator: a module installed again
                    # brings its admin role back into the composite.
                    self._admin_mark(name, self.role_info.get(name), False)
                changed = True
        if changed and self.apply:
            self.role_info = self._roles()

    def _admin_mark(self, name: str, role: dict | None, marked: bool) -> None:
        """Set or clear `papaia.admin-composite` on a module admin role (one audited
        write; nothing is written without `apply`)."""
        action = f"marked as a member of {ADMIN_ROLE}" if marked else f"{ADMIN_ROLE} mark removed"
        body = _with_admin_mark(role, marked) if self.apply and role else None
        if self.apply and body is None:
            self.skip(Change("role", name, action, "mark_admin_composite"), "it does not exist")
            return
        self.do(
            Change("role", name, action, "mark_admin_composite"),
            "PUT",
            f"/roles/{urllib.parse.quote(name)}",
            body,
        )

    def _expand(self, name: str, visiting: frozenset[str] = frozenset()) -> tuple[set, set]:
        """The realm roles and the client roles (`client:role`) a role brings into a
        token through its composite, transitively."""
        if name in self._expanded:
            return self._expanded[name]
        realm: set[str] = set()
        client: set[str] = set()
        if (self.role_info.get(name) or {}).get("composite") and name not in visiting:
            path = f"/roles/{urllib.parse.quote(name)}/composites"
            for role in self.call("GET", path) or []:
                if role.get("clientRole"):
                    owner = self.client_names.get(role.get("containerId"), "client")
                    client.add(f"{owner}:{role['name']}")
                    continue
                realm.add(role["name"])
                inner_realm, inner_client = self._expand(role["name"], visiting | {name})
                realm |= inner_realm
                client |= inner_client
        self._expanded[name] = (realm, client)
        return realm, client

    def _token_scope(self, spec: ClientSpec) -> set[str]:
        """The roles of the client's token scope: the planned ones that exist (or are
        created by this run), without papaia-admin and without any role whose composite
        reaches beyond the set or into client roles."""
        known = set(self.role_info) | set(self.plan.roles)
        wanted = {r for r in spec.role_scope if r in known and r != ADMIN_ROLE}
        while True:
            dropped = set()
            for role in sorted(wanted):
                realm, client = self._expand(role)
                outside = sorted((realm - wanted) | client)
                if outside:
                    dropped.add(role)
                    self._note(
                        f"role {role} is not mapped into the token scope of {spec.client_id}: "
                        f"its composite reaches {', '.join(outside)}"
                    )
            if not dropped:
                return wanted
            wanted -= dropped

    def _scope_mapping(self, name: str) -> set[str]:
        """The realm roles the exchange scope `name` maps (ADR 0040): its planned pairing
        roles that exist (or are created by this run), without papaia-admin and without
        any role whose composite reaches beyond the set or into client roles."""
        if name in self._scope_maps:
            return self._scope_maps[name]
        known = set(self.role_info) | set(self.plan.roles)
        wanted = set()
        for role in sorted(self.plan.scope_roles.get(name, ())):
            if role in NEVER_PAIRING_ROLES:
                continue
            if role in known:
                wanted.add(role)
            else:
                self._note(f"role {role} is mapped into {name} once it exists in the realm")
        while True:
            dropped = set()
            for role in sorted(wanted):
                realm, client = self._expand(role)
                outside = sorted((realm - wanted) | client)
                if outside:
                    dropped.add(role)
                    self._note(
                        f"role {role} is not mapped into {name}: its composite reaches "
                        f"{', '.join(outside)}"
                    )
            if not dropped:
                break
            wanted -= dropped
        self._scope_maps[name] = wanted
        return wanted

    def exchange_scope_roles(self) -> None:
        """Map the roles of `_scope_mapping` into each exchange scope (`exchange_scopes`
        removed every other one): Keycloak then lets these roles, where the person holds
        them, into a token issued with the scope, also an exchanged one. One audited row
        per role, named `<scope>/<role>`."""
        if not self.plan.scope_roles:
            return
        scopes = self._scopes()
        for name in sorted(self.plan.scope_roles):
            if name not in self.plan.exchange_scopes:
                continue
            wanted = self._scope_mapping(name)
            scope = scopes.get(name)
            base = f"/client-scopes/{(scope or {}).get('id')}/scope-mappings/realm"
            have = set()
            if scope is not None:
                have = {r["name"] for r in self.call("GET", base) or []}
            for role in sorted(wanted - have):
                if scope is None and self.apply:
                    self.skip(
                        Change("client-scope", f"{name}/{role}", f"realm role {role} into its "
                               "scope mappings", "add_scope_role", "exchange_right_changed"),
                        f"client scope {name} does not exist",
                    )
                    continue
                rep = (
                    self.call("GET", f"/roles/{urllib.parse.quote(role)}") if self.apply else None
                )
                self.do(
                    Change(
                        "client-scope",
                        f"{name}/{role}",
                        f"realm role {role} into its scope mappings (pairing roles)",
                        "add_scope_role",
                        "exchange_right_changed",
                    ),
                    "POST",
                    base,
                    [rep],
                )

    # exchange scopes ------------------------------------------------------
    def exchange_scopes(self) -> None:
        scopes = self._scopes()
        for name, audience in sorted(self.plan.exchange_scopes.items()):
            scope = scopes.get(name)
            if scope is None:
                rep = {
                    "name": name,
                    "protocol": "openid-connect",
                    "attributes": dict(_SCOPE_ATTRIBUTES),
                    "protocolMappers": _exchange_mappers(audience),
                }
                self.do(
                    Change(
                        "client-scope", name, "created", "create_scope", "exchange_right_changed"
                    ),
                    "POST",
                    "/client-scopes",
                    rep,
                )
                continue
            self.scope_settings(name, scope)
            # An exchange scope carries an audience and no role but its pairing roles
            # (also when adopted; `exchange_scope_roles` maps those), and the claims of
            # `_exchange_claim_mappers`: the token scope's realm roles as the flat claim
            # `roles`, for GROUP_AUDIENCES the person's groups. A scope of an earlier core without
            # one of them gets it here; any other mapper, a changed one of these included,
            # is removed.
            self.scope_roles(name, scope["id"], self._scope_mapping(name),
                             "exchange_right_changed")
            claims = {m["name"]: m for m in _exchange_claim_mappers(audience)}
            has_audience = False
            kept: set[str] = set()
            stale = []
            for mapper in scope.get("protocolMappers") or []:
                wanted = claims.get(mapper.get("name"))
                if not has_audience and _mapper_matches(mapper, audience):
                    has_audience = True
                elif wanted and wanted["name"] not in kept and _same_mapper(mapper, wanted):
                    kept.add(wanted["name"])
                else:
                    stale.append(mapper)
            base = f"/client-scopes/{scope['id']}/protocol-mappers/models"
            for mapper in stale:
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"mapper {mapper.get('name')} removed",
                        "remove_mapper",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"{base}/{mapper['id']}",
                )
            if not has_audience:
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"audience mapper set to {audience}",
                        "set_mapper",
                        "exchange_right_changed",
                    ),
                    "POST",
                    base,
                    _audience_mapper(audience),
                )
            for claim, mapper in claims.items():
                if claim in kept:
                    continue
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"mapper {claim} set ({_CLAIM_TEXTS[claim]})",
                        "set_mapper",
                        "exchange_right_changed",
                    ),
                    "POST",
                    base,
                    mapper,
                )

    def _holds_policy(self, policy: dict) -> bool:
        """A policy that restricts a held scope stays, as long as every scope it names
        stays too: the identity provider refuses a policy that names a missing one."""
        named = {
            scope
            for condition in policy.get("conditions") or []
            for scope in (condition.get("configuration") or {}).get("scopes") or []
        }
        kept = self.plan.held_scopes | set(self.plan.exchange_scopes)
        return bool(named & self.plan.held_scopes) and named <= kept

    def stale_exchange_scopes(self) -> None:
        """A managed `aud-*` scope without a confirmed pairing is removed; this runs after
        the client policies, which no longer name it by then."""
        for name, scope in sorted(self._scopes().items()):
            managed = (scope.get("attributes") or {}).get(MANAGED) == "true"
            if (
                managed
                and is_exchange_scope(name)
                and name not in self.plan.exchange_scopes
                and name not in self.plan.held_scopes
            ):
                self.do(
                    Change(
                        "client-scope",
                        name,
                        "removed, no confirmed pairing",
                        "delete_scope",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"/client-scopes/{scope['id']}",
                )

    # decision scopes ------------------------------------------------------
    def _taken_back(self, name: str, scopes: dict[str, dict]) -> bool:
        """Whether the sync takes the scope from whoever the plan does not give it to:
        `offline_access`, an exchange scope, and a decision scope an add-on declares or the
        sync manages. Any other scope of that form is the operator's own."""
        if not dc.is_decision_scope(name):
            return _assigned_per_client(name)
        attributes = (scopes.get(name) or {}).get("attributes") or {}
        return name in self.plan.decision_scopes or attributes.get(MANAGED) == "true"

    def decision_scopes(self) -> None:
        """The scopes of `decision_clients`: a name in the token and nothing else. Every
        mapper and every role mapping is removed, also from a scope that was created by
        hand and is adopted here."""
        scopes = self._scopes()
        for name in sorted(self.plan.decision_scopes):
            scope = scopes.get(name)
            if scope is None:
                self.do(
                    Change(
                        "client-scope", name, "created", "create_scope", "exchange_right_changed"
                    ),
                    "POST",
                    "/client-scopes",
                    {
                        "name": name,
                        "protocol": "openid-connect",
                        "attributes": dict(_SCOPE_ATTRIBUTES),
                        "protocolMappers": [],
                    },
                )
                continue
            self.scope_settings(name, scope)
            self.scope_roles(name, scope["id"], set(), "exchange_right_changed")
            for mapper in scope.get("protocolMappers") or []:
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"mapper {mapper.get('name')} removed",
                        "remove_mapper",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"/client-scopes/{scope['id']}/protocol-mappers/models/{mapper['id']}",
                )

    def stale_decision_scopes(self) -> None:
        """A managed decision scope no installed add-on declares is removed."""
        for name, scope in sorted(self._scopes().items()):
            managed = (scope.get("attributes") or {}).get(MANAGED) == "true"
            if managed and dc.is_decision_scope(name) and name not in self.plan.decision_scopes:
                self.do(
                    Change(
                        "client-scope",
                        name,
                        "removed, no installed add-on declares it",
                        "delete_scope",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"/client-scopes/{scope['id']}",
                )

    def person_scope(self) -> None:
        """The shared person scope, while a planned client has it as a default scope:
        exactly the mappers of PERSON_MAPPERS, no role mapping. Any other mapper is
        removed (one that adds an audience or takes claims from the request with event
        `exchange_right_changed`); a changed one is removed and added again."""
        if not self.plan.person_scope:
            return
        wanted = _person_mappers()
        scope = self._scopes().get(PERSON_SCOPE)
        if scope is None:
            rep = {
                "name": PERSON_SCOPE,
                "protocol": "openid-connect",
                "attributes": dict(_SCOPE_ATTRIBUTES),
                "protocolMappers": wanted,
            }
            self.do(
                Change("client-scope", PERSON_SCOPE, "created", "create_scope"),
                "POST",
                "/client-scopes",
                rep,
            )
            return
        self.scope_settings(PERSON_SCOPE, scope, "config_changed")
        self.scope_roles(PERSON_SCOPE, scope["id"], set(), "config_changed")
        base = f"/client-scopes/{scope['id']}/protocol-mappers/models"
        kept: set[str] = set()
        for mapper in scope.get("protocolMappers") or []:
            target = _named(wanted, mapper.get("name") or "")
            if target is not None and target["name"] not in kept and _same_mapper(mapper, target):
                kept.add(target["name"])
                continue
            event = "exchange_right_changed"
            if mapper.get("protocolMapper") == CLAIMS_PARAM_MAPPER:
                why = "takes claims from the request"
            elif _adds_audience(mapper):
                why = "adds an audience"
            else:
                why, event = "not one of the shared person claims", "config_changed"
                if target is not None:
                    why = "differs from the shared person claims"
            self.do(
                Change(
                    "client-scope",
                    PERSON_SCOPE,
                    f"mapper {mapper.get('name')} removed ({why})",
                    "remove_mapper",
                    event,
                    "delete",
                ),
                "DELETE",
                f"{base}/{mapper['id']}",
            )
        for mapper in wanted:
            if mapper["name"] in kept:
                continue
            self.do(
                Change("client-scope", PERSON_SCOPE, f"mapper {mapper['name']} set", "set_mapper"),
                "POST",
                base,
                mapper,
            )

    def scope_settings(self, name: str, scope: dict, event: str = "exchange_right_changed") -> None:
        """Protocol and attributes of a managed scope. A scope that a module's own
        setup created is adopted: it gets `papaia.managed=true`, so revoking the last
        confirmed pairing of an exchange scope removes it."""
        attributes = dict(scope.get("attributes") or {})
        drift = ["protocol"] if scope.get("protocol") != "openid-connect" else []
        drift += sorted(k for k, v in _SCOPE_ATTRIBUTES.items() if attributes.get(k) != v)
        if not drift:
            return
        action = (
            "adopted as managed"
            if attributes.get(MANAGED) != "true"
            else f"settings corrected ({', '.join(drift)})"
        )
        attributes.update(_SCOPE_ATTRIBUTES)
        self.do(
            Change("client-scope", name, action, "update_scope", event),
            "PUT",
            f"/client-scopes/{scope['id']}",
            {
                "id": scope["id"],
                "name": name,
                "protocol": "openid-connect",
                "attributes": attributes,
            },
        )

    def scope_roles(self, name: str, scope_id: str, keep: set[str], event: str) -> None:
        """Remove every role scope mapping of a client scope but the realm roles in
        `keep`: Keycloak adds a scope's mapped roles to every token issued with it, also
        to an exchanged one and with `fullScopeAllowed: false`. One row per role, named
        `<scope>/<role>` (`<scope>/<client>:<role>` for a client role)."""
        base = f"/client-scopes/{scope_id}/scope-mappings"
        mappings = self.call("GET", base) or {}
        for role in sorted(mappings.get("realmMappings") or [], key=lambda r: r["name"]):
            if role["name"] in keep:
                continue
            self.do(
                Change(
                    "client-scope",
                    f"{name}/{role['name']}",
                    f"realm role {role['name']} out of its scope mappings",
                    "remove_scope_role",
                    event,
                    "delete",
                ),
                "DELETE",
                f"{base}/realm",
                [role],
            )
        for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
            for role in sorted(entry.get("mappings") or [], key=lambda r: r["name"]):
                self.do(
                    Change(
                        "client-scope",
                        f"{name}/{client_id}:{role['name']}",
                        f"{client_id} role {role['name']} out of its scope mappings",
                        "remove_scope_role",
                        event,
                        "delete",
                    ),
                    "DELETE",
                    f"{base}/clients/{entry['id']}",
                    [role],
                )

    def shared_scopes(self) -> None:
        """Keycloak's default scopes and `offline_access` are shared by every managed
        client. They map no role, except `offline_access`, which maps only its own role,
        and that role is no composite; they carry no role-adding mapper and no mapper
        that adds an audience (but Keycloak's audience resolve mapper of `roles`).
        Everything else is removed: it would put a role or a fixed audience into every
        managed client's token, also an exchanged one."""
        scopes = self._scopes()
        for name in sorted(DEFAULT_SCOPES | {OFFLINE}):
            scope = scopes.get(name)
            if scope is None:
                continue
            event = _exchange_event(name)
            keep = {OFFLINE} if name == OFFLINE else set()
            self.scope_roles(name, scope["id"], keep, event)
            for mapper in scope.get("protocolMappers") or []:
                if mapper.get("protocolMapper") == CLAIMS_PARAM_MAPPER:
                    why, mapper_event = "takes claims from the request", "exchange_right_changed"
                elif _adds_audience(mapper) and not _own_resolve_mapper(name, mapper):
                    why, mapper_event = "adds an audience", "exchange_right_changed"
                elif _adds_role(mapper):
                    why, mapper_event = "adds roles", event
                else:
                    continue
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"mapper {mapper.get('name')} removed ({why})",
                        "remove_mapper",
                        mapper_event,
                        "delete",
                    ),
                    "DELETE",
                    f"/client-scopes/{scope['id']}/protocol-mappers/models/{mapper['id']}",
                )
        if (self.role_info.get(OFFLINE) or {}).get("composite"):
            path = f"/roles/{OFFLINE}/composites"
            for role in self.call("GET", path) or []:
                owner = self.client_names.get(role.get("containerId")) or self._client_name(
                    role.get("containerId")
                )
                label = f"{owner}:{role['name']}" if role.get("clientRole") else role["name"]
                self.do(
                    Change(
                        "role",
                        OFFLINE,
                        f"{label} removed from the composite",
                        "remove_composite",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    path,
                    [role],
                )

    def _client_name(self, uid: str | None) -> str:
        if uid and not self.client_names:
            self.client_names = {c["id"]: cid for cid, c in self._clients().items()}
        return self.client_names.get(uid or "", "client")

    def realm_defaults(self) -> None:
        """Neither `offline_access` nor an exchange or decision scope is a default or
        optional scope of new clients: they are assigned per client only."""
        scopes = self._scopes()
        for kind in ("default", "optional"):
            for scope in self.call("GET", f"/default-{kind}-client-scopes") or []:
                name = scope["name"]
                if self._taken_back(name, scopes):
                    self.do(
                        Change(
                            "realm",
                            kcs._REALM,
                            f"{name} removed from the {kind} scopes of new clients",
                            "remove_default_scope",
                            "exchange_right_changed",
                            "delete",
                        ),
                        "DELETE",
                        f"/default-{kind}-client-scopes/{scope['id']}",
                    )

    # clients --------------------------------------------------------------
    def client(self, spec: ClientSpec, current: dict | None, scopes: dict[str, dict]) -> None:
        rep = spec.representation()
        if current is None:
            rep["defaultClientScopes"] = sorted(spec.default_scopes)
            rep["optionalClientScopes"] = sorted(spec.optional_scopes)
            if spec.person_id:
                rep["protocolMappers"] = [_person_id_mapper()]
            event = "exchange_right_changed" if spec.optional_scopes else "config_changed"
            self.do(
                Change("client", spec.client_id, "created", "create_client", event),
                "POST",
                "/clients",
                rep,
            )
            if not self.apply:
                return
            current = self._clients()[spec.client_id]
            if spec.role_scope:
                self.role_scope(spec, current["id"])
            if spec.service_account:
                # Created without a key: the key is registered as a change of its own.
                self.credential(spec, current)
            if spec.key_file is not None:
                self.client_key(spec, current)
            return

        uid = current["id"]
        drift = sorted(
            k for k, v in rep.items() if k not in ("attributes", "clientId") and current.get(k) != v
        )
        attributes = dict(current.get("attributes") or {})
        drift += sorted(k for k, v in rep["attributes"].items() if attributes.get(k) != v)
        if drift:
            attributes.update(rep["attributes"])
            body = {k: v for k, v in rep.items() if k != "clientId"}
            body["attributes"] = attributes
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"settings corrected ({', '.join(drift)})",
                    "update_client",
                ),
                "PUT",
                f"/clients/{uid}",
                body,
            )
        kept_mappers = []
        for mapper in current.get("protocolMappers") or []:
            if mapper.get("protocolMapper") == CLAIMS_PARAM_MAPPER:
                why, event = "takes claims from the request", "exchange_right_changed"
            elif _adds_audience(mapper):
                why, event = "fixed audience", "exchange_right_changed"
            elif _adds_role(mapper):
                why, event = "adds roles", "config_changed"
            else:
                kept_mappers.append(mapper)
                continue
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"mapper {mapper.get('name')} removed ({why})",
                    "remove_client_mapper",
                    event,
                    "delete",
                ),
                "DELETE",
                f"/clients/{uid}/protocol-mappers/models/{mapper['id']}",
            )
        self.person_id_mapper(spec, kept_mappers, uid)
        for kind, wanted in (("default", spec.default_scopes), ("optional", spec.optional_scopes)):
            have = set(current.get(f"{kind}ClientScopes") or [])
            base = f"/clients/{uid}/{kind}-client-scopes"
            for name in sorted(have - wanted):
                self.by_id(
                    Change(
                        "client",
                        spec.client_id,
                        _scope_removed(kind, name, spec.token_exchange),
                        "remove_scope",
                        _exchange_event(name),
                        "delete",
                    ),
                    "DELETE",
                    base,
                    (scopes.get(name) or {}).get("id"),
                    f"client scope {name}",
                )
            for name in sorted(wanted - have):
                self.by_id(
                    Change(
                        "client",
                        spec.client_id,
                        f"{kind} scope {name} added",
                        "add_scope",
                        _exchange_event(name),
                    ),
                    "PUT",
                    base,
                    (scopes.get(name) or {}).get("id"),
                    f"client scope {name}",
                )
        self.role_scope(spec, uid)
        self.client_roles(spec, uid)
        if spec.service_account:
            self.credential(spec, dict(current, attributes=attributes))
        if spec.key_file is not None:
            # The settings drift above already covers the authenticator and attributes.
            settled = {k: v for k, v in rep.items() if k not in ("attributes", "clientId")}
            self.client_key(spec, dict(current, **settled, attributes=attributes))

    def person_id_mapper(self, spec: ClientSpec, mappers: list[dict], uid: str) -> None:
        """A client that issues tokens for persons carries exactly PERSON_ID_MAPPER; on
        every other managed client no mapper writes `person_id`. A mapper of that name or
        claim that differs is removed (and the wanted one added again). `mappers`: the
        client's mappers without those this run has removed already."""
        wanted = _person_id_mapper() if spec.person_id else None
        base = f"/clients/{uid}/protocol-mappers/models"
        kept = False
        for mapper in mappers:
            claim = (mapper.get("config") or {}).get("claim.name")
            if PERSON_ID_CLAIM not in (mapper.get("name"), claim):
                continue
            if wanted is not None and not kept and _same_mapper(mapper, wanted):
                kept = True
                continue
            why = (
                "differs from the person id mapper"
                if wanted is not None
                else "the client issues no token for persons"
            )
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"mapper {mapper.get('name')} removed ({why})",
                    "remove_client_mapper",
                    "config_changed",
                    "delete",
                ),
                "DELETE",
                f"{base}/{mapper['id']}",
            )
        if wanted is not None and not kept:
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"mapper {PERSON_ID_CLAIM} added (the person in its tokens)",
                    "add_mapper",
                    "config_changed",
                ),
                "POST",
                base,
                wanted,
            )

    # client keys ----------------------------------------------------------
    def client_key(self, spec: ClientSpec, current: dict) -> None:
        """Keycloak holds exactly the public keys of the client's declared key file, with
        `client-jwt`. A missing or refused file fails `--check`; the sync removes registered
        keys, since none of them comes from a file any more (the client cannot sign in)."""
        absent = (
            f"key file {spec.key_file} not used"
            if spec.key_refused
            else f"no key file {spec.key_file}"
        )
        if spec.key_missing:
            missing = Change("client", spec.client_id, absent, "set_client_key", KEY_EVENT)
            if self.apply:
                self._note(f"client {spec.client_id}: {absent}")
            else:
                self.report(missing)
        attributes = dict(current.get("attributes") or {})
        try:
            registered = json.loads(attributes.get("jwks.string") or "{}").get("keys") or []
        except (ValueError, AttributeError):
            registered = None
        rep = spec.representation()
        stale = current.get("clientAuthenticatorType") != "client-jwt" or any(
            attributes.get(k) != v for k, v in rep["attributes"].items()
        )
        if registered == spec.jwks and not stale:
            return
        if registered == spec.jwks:
            action, operation = "key settings corrected", "set_client_key"
        elif spec.key_missing:
            why = "key file not used" if spec.key_refused else "no key file"
            action, operation = f"registered keys removed, {why}", "rotate_client_key"
        elif not registered:
            action, operation = f"public key registered from {spec.key_file}", "set_client_key"
        else:
            action = f"registered keys replaced by the keys of {spec.key_file}"
            operation = "rotate_client_key"
        attributes["jwks.string"] = (
            json.dumps({"keys": spec.jwks}, sort_keys=True) if spec.jwks else ""
        )
        body = {k: v for k, v in rep.items() if k != "clientId"}
        body["attributes"] = dict(attributes, **body["attributes"])
        self.do(
            Change("client", spec.client_id, action, operation, KEY_EVENT),
            "PUT",
            f"/clients/{current['id']}",
            body,
        )

    # service accounts -----------------------------------------------------
    def credential(self, spec: ClientSpec, current: dict) -> None:
        """Keycloak holds exactly the public key of the account's key file. A missing key
        file gets a new key pair (the module must then read the new file); any other
        registered key (a stranger's, or the old one of an interrupted rotation) goes."""
        account = spec.client_id
        jwk = self.keys.public_jwk(account)
        attributes = dict(current.get("attributes") or {})
        try:
            registered = json.loads(attributes.get("jwks.string") or "{}").get("keys")
        except (ValueError, AttributeError):
            registered = None
        if jwk is not None and registered == [jwk]:
            return
        if jwk is None:
            action = "new key pair, no key file in the configuration directory"
        elif not registered:
            action = "public key registered"
        else:
            action = "registered keys set to the key file's public key"
        change = Change(
            SERVICE_ACCOUNT, account, action, "set_key", "service_account_rotated", "write"
        )
        if self.apply and jwk is None:
            jwk = self.keys.generate(account)
        attributes["jwks.string"] = json.dumps({"keys": [jwk]}, sort_keys=True) if jwk else ""
        attributes[ROTATED_AT] = _now_iso()
        body = {k: v for k, v in spec.representation().items() if k != "clientId"}
        body["attributes"] = dict(attributes, **body["attributes"])
        self.do(change, "PUT", f"/clients/{current['id']}", body)

    def _is_withheld(self, client_id: str, client: dict) -> bool:
        """Whether the client belongs to a withheld add-on and to nothing that is planned."""
        attributes = client.get("attributes") or {}
        if client_id in self.plan.clients:
            return False
        if attributes.get(MANAGED) == "true":
            return attributes.get(OWNER) in self.plan.withheld
        return client_id in self.plan.withheld_accounts

    def withheld_clients(self, clients: dict[str, dict]) -> bool:
        """Switch off the clients of withheld add-ons, and on again those an earlier sync
        switched off once their add-on carries its name. Nothing is deleted, so neither a
        key nor an assignment has to be made again. One switched off by hand stays as it
        is. True when there was something to do."""
        found = False
        for client_id, client in sorted(clients.items()):
            marked = (client.get("attributes") or {}).get(WITHHELD) == "true"
            if self._is_withheld(client_id, client):
                if client.get("enabled") is False:
                    continue
                action, changes = "switched off, its add-on is withheld", {
                    "enabled": False, "attributes": {WITHHELD: "true"}}
            elif marked and (
                client_id in self.plan.clients
                or client_id in self.plan.legacy_accounts
                or (client.get("attributes") or {}).get(OWNER) in self.plan.standing
            ):
                action, changes = "switched on, its add-on is no longer withheld", {
                    "enabled": True, "attributes": {WITHHELD: ""}}
            else:
                continue
            found = True
            self.do(
                Change("client", client_id, action, "update_client"),
                "PUT",
                f"/clients/{client['id']}",
                rh.client_update(client, **changes),
            )
        return found

    def undeclared_accounts(self, clients: dict[str, dict]) -> None:
        """Clients with an active service account are exactly the declared ones (and the
        sync account). A managed account without declaration is deleted with its key
        folder; another client loses its service account. `--check` reports both first.
        A registered legacy account of a module's own setup is named, not changed."""
        kept = set(self.plan.clients) | set(CORE_ACCOUNTS) | self.plan.held_accounts
        for client_id, client in sorted(clients.items()):
            if client_id in kept or self._is_withheld(client_id, client):
                continue
            attributes = client.get("attributes") or {}
            if attributes.get(MANAGED) == "true" and attributes.get(KIND) == SERVICE_ACCOUNT:
                if (client_id, attributes.get(OWNER)) in self.plan.held_declared:
                    continue
                self.do(
                    Change(
                        SERVICE_ACCOUNT,
                        client_id,
                        "removed, no installed module declares it",
                        "delete_service_account",
                        effect="delete",
                    ),
                    "DELETE",
                    f"/clients/{client['id']}",
                )
                if self.apply and self.keys:
                    with contextlib.suppress(ValueError):
                        self.keys.remove(client_id)
            elif not client.get("serviceAccountsEnabled") or client.get("bearerOnly"):
                continue
            elif client_id in self.plan.legacy_accounts:
                self._note(
                    f"service account {client_id} is created by its module's own setup, not "
                    "declared in service_accounts[]; it is left as it is"
                )
            else:
                self.do(
                    Change(
                        "client",
                        client_id,
                        "service account turned off, it is not declared",
                        "remove_service_account",
                        effect="delete",
                    ),
                    "PUT",
                    f"/clients/{client['id']}",
                    rh.client_update(client, serviceAccountsEnabled=False),
                )

    def account_users(self) -> None:
        """A service-account user holds exactly the roles of its account's token scope
        (and the realm's default roles), no client role and no group: Keycloak gives a
        client_credentials token the user's roles within the client's scope."""
        act = self.master
        clients = self._clients() if self.apply else None
        for spec in self._accounts:
            current = (clients or {}).get(spec.client_id) or self._existing(spec.client_id)
            if current is None or not current.get("serviceAccountsEnabled"):
                continue
            user = act.call("GET", f"/clients/{current['id']}/service-account-user")["id"]
            for group in act.call("GET", f"/users/{user}/groups") or []:
                act.do(
                    Change(
                        SERVICE_ACCOUNT,
                        spec.client_id,
                        f"left group {group.get('path') or group.get('name')}",
                        "revoke_service_account_role",
                        effect="delete",
                    ),
                    "DELETE",
                    f"/users/{user}/groups/{group['id']}",
                )
            base = f"/users/{user}/role-mappings"
            mappings = act.call("GET", base) or {}
            wanted = self._token_scope(spec)
            have = {r["name"]: r for r in mappings.get("realmMappings") or []}
            allowed = wanted | {f"default-roles-{kcs._REALM}"}
            extra = [have[n] for n in sorted(set(have) - allowed)]
            if extra:
                act.do(
                    Change(
                        SERVICE_ACCOUNT,
                        spec.client_id,
                        f"realm roles out of its rights: {_names(extra)}",
                        "revoke_service_account_role",
                        effect="delete",
                    ),
                    "DELETE",
                    f"{base}/realm",
                    extra,
                )
            missing = sorted(wanted - set(have))
            if missing:
                reps = (
                    [act.call("GET", f"/roles/{urllib.parse.quote(n)}") for n in missing]
                    if self.apply
                    else []
                )
                act.do(
                    Change(
                        SERVICE_ACCOUNT,
                        spec.client_id,
                        f"realm roles granted: {', '.join(missing)}",
                        "grant_service_account_role",
                    ),
                    "POST",
                    f"{base}/realm",
                    reps,
                )
            for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
                roles = entry.get("mappings") or []
                if roles:
                    act.do(
                        Change(
                            SERVICE_ACCOUNT,
                            spec.client_id,
                            f"{client_id} roles out of its rights: {_names(roles)}",
                            "revoke_service_account_role",
                            effect="delete",
                        ),
                        "DELETE",
                        f"{base}/clients/{entry['id']}",
                        roles,
                    )

    def _existing(self, client_id: str) -> dict | None:
        found = self.call("GET", f"/clients?clientId={urllib.parse.quote(client_id)}") or []
        return {k: v for k, v in found[0].items() if k != "secret"} if found else None

    def login_events(self) -> None:
        """Last use of a service account is its last CLIENT_LOGIN event: the realm stores
        that event type while any account is declared. Event types an operator chose are
        kept; with every type stored (an empty list) nothing changes."""
        if not self._accounts:
            return
        config = self.master.call("GET", "/events/config") or {}
        types = list(config.get("enabledEventTypes") or [])
        enabled = bool(config.get("eventsEnabled"))
        if enabled and (not types or LOGIN_EVENT in types):
            return
        body = dict(config)
        body["eventsEnabled"] = True
        body["enabledEventTypes"] = sorted(set(types if enabled else []) | {LOGIN_EVENT})
        if not config.get("eventsExpiration"):
            body["eventsExpiration"] = EVENTS_EXPIRATION
        self.master.do(
            Change(
                "realm",
                kcs._REALM,
                f"sign-ins of service accounts recorded ({LOGIN_EVENT} events)",
                "record_service_account_use",
            ),
            "PUT",
            "/events/config",
            body,
        )

    def client_roles(self, spec: ClientSpec, uid: str) -> None:
        """Keycloak puts a client's own client roles into its token scope, with their
        composites, whatever `fullScopeAllowed` says. Module roles are realm roles, so a
        client role of a managed client includes nothing but other roles of that client:
        every other composite is removed, one row each."""
        roles = self.call("GET", f"/clients/{uid}/roles") or []
        for role in sorted(roles, key=lambda r: r["name"]):
            if not role.get("composite"):
                continue
            path = f"/roles-by-id/{role['id']}/composites"
            inner = self.call("GET", path) or []
            for other in sorted(inner, key=lambda r: (r.get("containerId") or "", r["name"])):
                if other.get("clientRole") and other.get("containerId") == uid:
                    continue
                label = (
                    f"{self._client_name(other.get('containerId'))}:{other['name']}"
                    if other.get("clientRole")
                    else other["name"]
                )
                self.do(
                    Change(
                        "client",
                        spec.client_id,
                        f"role {role['name']} no longer includes {label}",
                        "remove_client_role_composite",
                        effect="delete",
                    ),
                    "DELETE",
                    path,
                    [other],
                )

    def role_scope(self, spec: ClientSpec, uid: str) -> None:
        mappings = self.call("GET", f"/clients/{uid}/scope-mappings") or {}
        path = f"/clients/{uid}/scope-mappings/realm"
        wanted = self._token_scope(spec)
        have = {r["name"]: r for r in mappings.get("realmMappings") or []}
        missing = sorted(wanted - set(have))
        extra = sorted(set(have) - wanted - self.plan.held_token_roles)
        if missing:
            reps = (
                [self.call("GET", f"/roles/{urllib.parse.quote(n)}") for n in missing]
                if self.apply
                else []
            )
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"roles in token scope: {', '.join(missing)}",
                    "add_role_scope",
                ),
                "POST",
                path,
                reps,
            )
        if extra:
            self.do(
                Change(
                    "client",
                    spec.client_id,
                    f"roles out of token scope: {', '.join(extra)}",
                    "remove_role_scope",
                    effect="delete",
                ),
                "DELETE",
                path,
                [have[n] for n in extra],
            )
        # Module roles are realm roles; no client role belongs in a module client's scope.
        for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
            roles = entry.get("mappings") or []
            if roles:
                self.do(
                    Change(
                        "client",
                        spec.client_id,
                        f"{client_id} roles out of token scope: {_names(roles)}",
                        "remove_client_role_scope",
                        effect="delete",
                    ),
                    "DELETE",
                    f"/clients/{uid}/scope-mappings/clients/{entry['id']}",
                    roles,
                )

    def exchange_elsewhere(self, clients: dict[str, dict], scopes: dict[str, dict]) -> None:
        """No client but an installed holder whose module declares delegation has
        offline_access, and no client but a managed one with a confirmed pairing has an
        `aud-*` scope (managed clients get exactly their planned scopes in `client`;
        pairings name only register clients, which are managed once installed). A holder
        or register client without an installed module is treated like any other client.
        A decision scope has only the clients its add-on names (`decision_clients`).
        Bearer-only clients never obtain a token, so a scope there has no effect, unless
        the client has token exchange switched on: no client with token exchange keeps an
        `aud-*` scope. Keycloak's own `realm-management` is bearer-only without exchange
        and cannot be changed from inside the realm."""
        for client_id, client in sorted(clients.items()):
            attributes = client.get("attributes") or {}
            exchange = attributes.get(TOKEN_EXCHANGE) == "true"
            if client_id in self.plan.clients or (client.get("bearerOnly") and not exchange):
                continue
            if client_id in self.plan.held_accounts:
                continue
            if attributes.get(MANAGED) == "true" and attributes.get(KIND) == SERVICE_ACCOUNT:
                continue  # an undeclared account is removed as a whole
            # A pairing of a template client (template_exchange) stays.
            kept = self.plan.template_scopes.get(client_id, set())
            for kind in ("default", "optional"):
                for name in sorted(client.get(f"{kind}ClientScopes") or []):
                    if not self._taken_back(name, scopes):
                        continue
                    if kind == "optional" and name in kept:
                        continue
                    self.by_id(
                        Change(
                            "client",
                            client_id,
                            _scope_removed(kind, name, exchange),
                            "remove_scope",
                            "exchange_right_changed",
                            "delete",
                        ),
                        "DELETE",
                        f"/clients/{client['id']}/{kind}-client-scopes",
                        (scopes.get(name) or {}).get("id"),
                        f"client scope {name}",
                    )

    def template_exchange(self, clients: dict[str, dict], scopes: dict[str, dict]) -> None:
        """The pairings of a client of the realm template (the manager for papaia-audit, set
        by the platform, and for papaia-connect, confirmed like any other): token exchange
        on and the pairing's `aud-*` optional scope. Nothing else of the client is changed;
        `exchange_elsewhere` removes any other `aud-*` scope from it. A template client that
        does not exist is noted, not created."""
        for client_id, wanted in sorted(self.plan.template_scopes.items()):
            client = clients.get(client_id)
            if client is None:
                self._note(f"pairing waits for client {client_id}: not in the realm")
                continue
            if (client.get("attributes") or {}).get(TOKEN_EXCHANGE) != "true":
                body = rh.client_update(client, attributes={TOKEN_EXCHANGE: "true"})
                self.do(
                    Change(
                        "client",
                        client_id,
                        "token exchange switched on (pairing)",
                        "update_client",
                        "exchange_right_changed",
                    ),
                    "PUT",
                    f"/clients/{client['id']}",
                    body,
                )
                # The steps after this one update the client from the same reading.
                client["attributes"] = body["attributes"]
            have = set(client.get("optionalClientScopes") or [])
            for name in sorted(wanted - have):
                self.by_id(
                    Change(
                        "client",
                        client_id,
                        f"optional scope {name} added (pairing)",
                        "add_scope",
                        "exchange_right_changed",
                    ),
                    "PUT",
                    f"/clients/{client['id']}/optional-client-scopes",
                    (scopes.get(name) or {}).get("id"),
                    f"client scope {name}",
                )

    def never_audience(self) -> None:
        """No client that exchanges tokens is an audience, the chain holder aside: no
        scope `aud-<client>` and no audience mapper naming it, on any client scope or any
        client. Managed clients, Keycloak's shared scopes, the exchange scopes and the
        decision scopes are already checked above (they carry no foreign audience at all)."""
        never = self.plan.never_audiences
        checked = DEFAULT_SCOPES | {OFFLINE} | set(self.plan.exchange_scopes)
        checked |= self.plan.decision_scopes
        if self.plan.person_scope:
            checked |= {PERSON_SCOPE}
        for name, scope in sorted(self._scopes().items()):
            # An exchange client is never an audience, so the kit builds no scope for it;
            # one found in the realm is recognised by its form.
            if (holder := kit_names.exchange_audience(name)) in never:
                self.do(
                    Change(
                        "client-scope",
                        name,
                        f"removed, {holder} exchanges tokens and is never an audience",
                        "delete_scope",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"/client-scopes/{scope['id']}",
                )
            elif name not in checked:
                base = f"/client-scopes/{scope['id']}/protocol-mappers/models"
                self._never_audience_mappers("client-scope", name, scope, base)
        for client_id, client in sorted(self._clients().items()):
            if client_id not in self.plan.clients:
                base = f"/clients/{client['id']}/protocol-mappers/models"
                self._never_audience_mappers("client", client_id, client, base)

    def chain_holder_mark(self) -> None:
        """`papaia.chain-holder` names the client `data-chain` applies to; no client but
        the installed chain holder carries it, with any value (the holder's own value is
        set in `client`). An empty value is how Keycloak removes an attribute."""
        holder = CHAIN_HOLDER if CHAIN_HOLDER in self.plan.clients else None
        for client_id, client in sorted(self._clients().items()):
            if client_id == holder or CHAIN_HOLDER_MARK not in (client.get("attributes") or {}):
                continue
            self.do(
                Change(
                    "client",
                    client_id,
                    f"attribute {CHAIN_HOLDER_MARK} removed (only {CHAIN_HOLDER} holds the chain)",
                    "remove_client_attribute",
                    "exchange_right_changed",
                    "delete",
                ),
                "PUT",
                f"/clients/{client['id']}",
                rh.client_update(client, attributes={CHAIN_HOLDER_MARK: ""}),
            )

    def _never_audience_mappers(self, kind: str, name: str, holder: dict, base: str) -> None:
        for mapper in holder.get("protocolMappers") or []:
            audience = _mapper_audience(mapper)
            if audience not in self.plan.never_audiences:
                continue
            if kind == "client" and self._relay_mapper(name, mapper):
                continue
            self.do(
                Change(
                    kind,
                    name,
                    f"mapper {mapper.get('name')} removed ({audience} is never an audience)",
                    "remove_mapper",
                    "exchange_right_changed",
                    "delete",
                ),
                "DELETE",
                f"{base}/{mapper['id']}",
            )

    # chat relay (ADR 0029) ------------------------------------------------
    def _relay_mapper(self, client_id: str, mapper: dict) -> bool:
        """The one mapper that may name the relay: on a chat client it serves, while the
        relay is planned, and exactly as the sync writes it."""
        return (
            chat_relay.RELAY in self.plan.clients
            and client_id in self.plan.chat_clients
            and _same_mapper(mapper, chat_servers.audience_mapper(chat_relay.RELAY))
        )

    def chat_relay_mapper(self, clients: dict[str, dict]) -> None:
        """While the relay is planned, every chat client it serves carries the relay's
        audience mapper, so the chat token reaches the relay; the never-audience step
        removes it (and every other mapper naming the relay) once the last opt-in goes or
        no chat runs."""
        if chat_relay.RELAY not in self.plan.clients:
            return
        for client_id in self.plan.chat_clients:
            chat = clients.get(client_id)
            if chat is not None:
                self._chat_relay_mapper(client_id, chat)

    def chat_memory_mappers(self, clients: dict[str, dict]) -> None:
        """With the profile `memory` off the chat client carries none of its mappers, so
        nobody who holds a chat token reads the groups of a person. With it on the role sync
        makes them from the rendered realm (lib/render_core.py)."""
        chat = clients.get(memory_profile.CHAT_CLIENT)
        if chat is None or memory_profile.AUDIENCE in self.plan.clients:
            return
        for mapper in chat.get("protocolMappers") or []:
            if mapper.get("name") in memory_profile.CHAT_MAPPERS:
                self.do(
                    Change(
                        "client",
                        memory_profile.CHAT_CLIENT,
                        f"mapper {mapper['name']} removed (the profile memory is off)",
                        "remove_mapper",
                        "exchange_right_changed",
                        "delete",
                    ),
                    "DELETE",
                    f"/clients/{chat['id']}/protocol-mappers/models/{mapper['id']}",
                )

    def _chat_relay_mapper(self, client_id: str, chat: dict) -> None:
        wanted = chat_servers.audience_mapper(chat_relay.RELAY)
        base = f"/clients/{chat['id']}/protocol-mappers/models"
        # Fresh when applying: the never-audience step may just have removed a mapper.
        if self.apply:
            chat = self._clients().get(client_id) or chat
        for mapper in chat.get("protocolMappers") or []:
            if mapper.get("name") != wanted["name"]:
                continue
            if _same_mapper(mapper, wanted):
                return
            self.do(
                Change(
                    "client",
                    client_id,
                    f"mapper {wanted['name']} replaced (it differed)",
                    "remove_mapper",
                    "exchange_right_changed",
                    "delete",
                ),
                "DELETE",
                f"{base}/{mapper['id']}",
            )
        self.do(
            Change(
                "client",
                client_id,
                f"mapper {wanted['name']} added (chat token for the chat relay)",
                "add_mapper",
                "exchange_right_changed",
            ),
            "POST",
            base,
            wanted,
        )

    def chat_relay_mark(self) -> None:
        """`papaia.chat-relay` names the client the policy `chat-relay` applies to; no
        other client carries it (an empty value removes it)."""
        for client_id, client in sorted(self._clients().items() if self.apply else []):
            if client_id == chat_relay.RELAY and client_id in self.plan.clients:
                continue
            if not (client.get("attributes") or {}).get(chat_relay.MARK):
                continue
            self.do(
                Change(
                    "client",
                    client_id,
                    f"attribute {chat_relay.MARK} removed (only {chat_relay.RELAY} holds it)",
                    "remove_client_attribute",
                    "exchange_right_changed",
                    "delete",
                ),
                "PUT",
                f"/clients/{client['id']}",
                rh.client_update(client, attributes={chat_relay.MARK: ""}),
            )

    def prefs_reader_marks(self) -> None:
        """Only a preferences reader that is set up now carries its marks (set in
        `client`). A registered reader without them lost its pairing, its key or its
        add-on: it loses the exchange and its registered keys as well."""
        readers = {c for c, s in self.plan.clients.items() if s.kind == PREFS_READER}
        for client_id, client in sorted(self._clients().items()):
            attributes = client.get("attributes") or {}
            marks = [m for m in (PREFS_READER_MARK, PREFS_READ_CLIENT_MARK) if m in attributes]
            if client_id in readers or not marks:
                continue
            removed = dict.fromkeys(marks, "")
            action = "marks of a preferences reader removed"
            if client_id in self.plan.prefs_readers:
                removed.update(
                    {TOKEN_EXCHANGE: "false", "jwks.string": "", "use.jwks.string": "",
                     "use.jwks.url": ""}
                )
                action = "reads no preferences any more: exchange off, keys and marks removed"
            self.do(
                Change(
                    "client",
                    client_id,
                    action,
                    "remove_client_attribute",
                    "exchange_right_changed",
                    "delete",
                ),
                "PUT",
                f"/clients/{client['id']}",
                rh.client_update(client, attributes=removed),
            )

    # client policies -------------------------------------------------------
    def prefs_reader_policies(self) -> None:
        """The policies of the preferences readers are in place before `client` switches
        their exchange on; `client_policies` aligns everything afterwards."""
        policies = {
            name: policy
            for name, policy in self.plan.policies.items()
            if name.startswith(PREFS_READ_POLICY_PREFIX)
        }
        if not policies or not self.apply:
            return
        for kind, wanted in (
            ("profiles", {p: self.plan.profiles[p] for v in policies.values()
                          for p in v["profiles"]}),
            ("policies", policies),
        ):
            have = (self.call("GET", f"/client-policies/{kind}") or {}).get(kind) or []
            self._align(kind, have, wanted, lambda n: False)

    def client_policies(self) -> None:
        """The realm's client profiles and policies the sync owns are exactly the planned
        ones; every other profile or policy is left as it is. Keycloak replaces the whole
        list on each write, so each change is one write of the full list (and one audit
        row): profiles the planned policies need first, then stale policies out and
        planned ones in, stale profiles last (a policy names its profiles)."""
        profiles = (self.call("GET", "/client-policies/profiles") or {}).get("profiles") or []
        policies = (self.call("GET", "/client-policies/policies") or {}).get("policies") or []
        profiles = self._align("profiles", profiles, self.plan.profiles, lambda n: False)
        policies = self._align("policies", policies, self.plan.policies, _managed_policy)
        used = {name for policy in policies for name in policy.get("profiles") or []}
        self._align(
            "profiles",
            profiles,
            self.plan.profiles,
            lambda n: (n in MANAGED_PROFILES or n.startswith(PREFS_READ_POLICY_PREFIX))
            and n not in used,
        )

    def _align(self, kind: str, items: list[dict], wanted: dict[str, dict], stale) -> list[dict]:
        """Remove each item named `stale(name)` that is not wanted, then add or correct
        each wanted one; one PUT of the whole list per change. Returns the new list."""
        noun, keys = _POLICY_KINDS[kind]
        label = f"client-{noun}"

        def write(change: Change, new: list[dict]) -> list[dict]:
            self.do(change, "PUT", f"/client-policies/{kind}", {kind: new})
            return new

        for item in list(items):
            name = item.get("name") or ""
            if stale(name) and name not in wanted and not self._holds_policy(item):
                change = Change(
                    label,
                    name,
                    "removed, no longer planned",
                    f"delete_{noun}",
                    "exchange_right_changed",
                    "delete",
                )
                items = write(change, [i for i in items if i.get("name") != name])
        for name, want in sorted(wanted.items()):
            have = _named(items, name)
            if have is not None and all(have.get(k) == want.get(k) for k in keys):
                continue
            if have is None:
                change = Change(label, name, "created", f"create_{noun}", "exchange_right_changed")
                items = write(change, [*items, want])
            else:
                change = Change(
                    label, name, "settings corrected", f"update_{noun}", "exchange_right_changed"
                )
                items = write(change, [want if i.get("name") == name else i for i in items])
        return items


# What the sync compares of a realm client policy or profile; Keycloak 26.7.0 returns
# them exactly as written (`mode` absent means the default mode).
_POLICY_KINDS = {
    "policies": ("policy", ("name", "description", "enabled", "mode", "conditions", "profiles")),
    "profiles": ("profile", ("name", "description", "executors")),
}


def _named(items: list[dict], name: str) -> dict | None:
    return next((i for i in items if i.get("name") == name), None)


def _mapper_audience(mapper: dict) -> str | None:
    config = mapper.get("config") or {}
    return config.get("included.client.audience") or config.get("included.custom.audience")


# ─────────────────────────────────────────────────────────────────────────
# the name list of the Paperless gate
# ─────────────────────────────────────────────────────────────────────────


def paperless_users_path(config_dir: Path) -> Path:
    return config_dir / PAPERLESS_USERS_REF


def paperless_users(call, roles: frozenset[str]) -> list[str]:
    """The user names of the active persons holding one of `roles` as an effective realm
    role (direct, through a group or a composite), sorted. `call` must be allowed to read
    accounts (the master admin). Service accounts are never listed: Keycloak leaves them
    out of the user list, and one that shows up anyway is skipped. A name that could not
    be compared with a header value safely is left out and noted by account id."""
    if not roles:
        return []
    names: set[str] = set()
    first = 0
    while True:
        page = call("GET", f"/users?briefRepresentation=true&first={first}&max={USER_PAGE}") or []
        for user in page:
            uid = user.get("id")
            if (
                user.get("enabled") is not True
                or user.get("serviceAccountClientLink")
                or not isinstance(uid, str)
                or not uid
            ):
                continue
            held = call(
                "GET", f"/users/{urllib.parse.quote(uid, safe='')}/role-mappings/realm/composite"
            )
            if not roles & {r.get("name") for r in held or []}:
                continue
            name = user.get("username")
            if not isinstance(name, str) or not _HEADER_NAME_RE.match(name):
                print(
                    f"  note: account {uid}: its user name cannot be compared with a header "
                    "value safely; it is not on the Paperless name list",
                    flush=True,
                )
                continue
            names.add(name)
        if len(page) < USER_PAGE:
            return sorted(names)
        first += USER_PAGE


def _gate_directory(config_dir: Path, *, create: bool) -> int | None:
    """A descriptor of the list's directory, created (0755) with `create`; None when it
    does not exist. A symbolic link, or a directory someone else could change, is
    refused."""
    directory = paperless_users_path(config_dir).parent
    if create:
        directory.parent.mkdir(mode=0o700, exist_ok=True)
        try:
            os.mkdir(directory, 0o755)
            os.chmod(directory, 0o755)  # the gate runs under its own uid and must read it
        except FileExistsError:
            pass
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RealmSyncError(
            f"{directory} cannot be opened safely (a symbolic link is refused): {exc.strerror}"
        ) from None
    try:
        _trusted(os.fstat(fd), directory, "the Paperless identity header")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_list(dfd: int | None, name: str) -> bytes | None:
    """The current list; None when there is none, b"" when it is no regular file."""
    if dfd is None:
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError:
        return b""  # a symbolic link or worse: replaced, never followed
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return b""
        return fh.read()


def _replace_list(dfd: int, name: str, content: bytes) -> None:
    """Write `content` beside the list and rename it into place: the gate reads either
    the old or the new list, never a part. A bind mount of the single file would keep
    the old inode, so the gate mounts the directory."""
    tmp = f".{name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dfd)
        raise
    os.fsync(dfd)


def ensure_paperless_users(config_dir: Path) -> bool:
    """Before an add-on serving mcp-paperless starts: the list's directory and, when it
    holds no list yet, an empty one in the format the sync writes. The gate mounts the
    directory, so Docker would refuse to start it without one (it never creates a bind
    source), and an empty list admits no name until the next sync writes the real one.
    An existing list, or anything else at its place, is never touched here. Returns
    whether the empty list was written."""
    name = paperless_users_path(config_dir).name
    dfd = _gate_directory(config_dir, create=True)
    assert dfd is not None  # created above
    try:
        if _read_list(dfd, name) is not None:
            return False
        doc = {"format": PAPERLESS_USERS_FORMAT, "users": []}
        _replace_list(dfd, name, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
        os.fsync(dfd)
        return True
    finally:
        os.close(dfd)


def sync_paperless_users(
    call, plan: Plan, config_dir: Path, *, apply: bool, audit: AuditLog | None = None
) -> list[Change]:
    """Compare the Paperless name list with the realm behind `call` (the master admin);
    with `apply`, rewrite it (or remove it when no module serves mcp-paperless). One
    audit row per write or removal, never with a name. Returns the deviation, if any."""
    users = None
    if plan.paperless_roles is not None:
        users = paperless_users(call, plan.paperless_roles)
    return write_paperless_users(users, config_dir, apply=apply, audit=audit, master=True)


def write_paperless_users(
    users: list[str] | None,
    config_dir: Path,
    *,
    apply: bool,
    audit: AuditLog | None = None,
    master: bool = False,
) -> list[Change]:
    """Compare the Paperless name list with `users` (None: no module serves
    mcp-paperless, the list goes); with `apply`, rewrite or remove it. `master`: the
    names were read with the master admin, otherwise the host account acted alone (the
    operator's list with an external identity provider, lib/paperless_gate_users.py).
    One audit row per write or removal, never with a name. Returns the deviation."""
    name = paperless_users_path(config_dir).name
    if users is None:
        target = None
    else:
        doc = {"format": PAPERLESS_USERS_FORMAT, "users": users}
        target = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    dfd = _gate_directory(config_dir, create=apply and target is not None)
    try:
        current = _read_list(dfd, name)
        if current == target:
            return []
        if users is None:
            change = Change(
                "file",
                PAPERLESS_USERS_REF,
                f"Paperless name list removed (no module serves {PAPERLESS_AUDIENCE})",
                "paperless_users.delete",
                effect="delete",
            )
        else:
            change = Change(
                "file",
                PAPERLESS_USERS_REF,
                f"Paperless name list written ({len(users)} name(s))",
                "paperless_users.write",
            )
        print(
            f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}", flush=True
        )
        if not apply:
            return [change]
        assert dfd is not None  # created above, or the list to remove exists
        actor = {"master": True} if master else {"host": True}
        try:
            if target is None:
                os.unlink(name, dir_fd=dfd)
            else:
                _replace_list(dfd, name, target)
        except OSError:
            if audit:
                audit.write(change, "error", "io", **actor)
            raise
        if audit:
            audit.write(change, "allowed", **actor)
        return [change]
    finally:
        if dfd is not None:
            os.close(dfd)


def sync_platform_groups(
    call, config_dir: Path, *, apply: bool, audit: AuditLog | None = None
) -> list[Change]:
    """Compare `platform/groups.json` with the groups of the realm behind `call` (the
    master admin); with `apply`, rewrite it. Only id, path, display name and the
    technical mark are written, never a member (catalog.groups_from_realm). One audit
    row per write. Returns the deviation, if any."""
    from . import catalog  # it imports the render path

    try:
        groups = catalog.groups_from_realm(call)
    except catalog.CatalogError as exc:
        raise RealmSyncError(str(exc)) from None
    if catalog.current_groups(config_dir) == groups:
        return []
    change = Change(
        "file",
        f"{catalog.CATALOG_DIR}/{catalog.GROUPS_FILE}",
        f"group list written ({len(groups)} group(s))",
        "platform_groups.write",
    )
    print(f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}", flush=True)
    if not apply:
        return [change]
    try:
        catalog.write_groups(config_dir, groups)
    except (OSError, catalog.CatalogError) as exc:
        if audit:
            audit.write(change, "error", "io", host=True)
        if isinstance(exc, catalog.CatalogError):
            raise RealmSyncError(str(exc)) from None
        raise
    # The master admin only read the groups; the write is a file on the host, so the row
    # names the host like the one for services.json (catalog.render).
    if audit:
        audit.write(change, "allowed", host=True)
    return [change]


def sync_template_users(
    call, hardening: rh.Hardening, *, apply: bool, audit: AuditLog | None = None
) -> list[Change]:
    """Take the known password away from the accounts the 1.9.0 realm template created
    (`admin`/`admin`, `testuser`/`testuser`) while they still have it (rh.known_password):
    `admin` gets KC_REALM_ADMIN_PASSWORD as a temporary password (changed at the next
    sign-in), every other one, and `admin` without that value, is disabled. `call` must
    be allowed to manage accounts (the master admin). One audit row per write, never with
    the password. Returns the deviations found (= the changes made when applying)."""
    actions = _Actions(call, apply, audit, master=True)
    for name in sorted(rh.TEMPLATE_USERS):
        query = urllib.parse.urlencode({"username": name, "exact": "true"})
        for user in call("GET", f"/users?{query}") or []:
            uid = user.get("id")
            if not isinstance(uid, str) or not uid:
                continue
            base = f"/users/{urllib.parse.quote(uid, safe='')}"
            if not rh.known_password(user, call("GET", f"{base}/credentials") or []):
                continue
            if name == rh.REALM_ADMIN and hardening.realm_admin_password:
                change = Change(
                    "user",
                    name,
                    f"the realm template's password replaced by {rh.REALM_ADMIN_PASSWORD_KEY}, "
                    "to be changed at the next sign-in",
                    "reset_template_password",
                )
                body = {
                    "type": "password",
                    "value": hardening.realm_admin_password,
                    "temporary": True,
                }
                actions.do(change, "PUT", f"{base}/reset-password", body)
            else:
                change = Change(
                    "user",
                    name,
                    "disabled, it still has the realm template's password",
                    "disable_template_user",
                )
                actions.do(change, "PUT", base, {"enabled": False})
    return actions.changes


def reconcile(
    call,
    plan: Plan,
    *,
    apply: bool,
    audit: AuditLog | None = None,
    keys: sak.KeyStore | None = None,
    master=None,
) -> list[Change]:
    """Compare the realm behind `call` with `plan`; with `apply`, correct every deviation.
    Returns the deviations found (= the changes made when applying). Declared service
    accounts need `keys` (their key folder) and `master` (the master admin's call)."""
    return _Reconciler(call, plan, apply, audit, keys=keys, master=master).run()


def keystore(config_dir: Path) -> sak.KeyStore:
    """The key pairs of the service accounts in the configuration directory."""
    return sak.KeyStore(config_dir / "security" / "service-accounts")


class MasterAdmin:
    """The master admin's Admin API call, signing in again when the token may be near
    its end (master tokens of admin-cli live 60 s by default)."""

    REFRESH_AFTER = 30.0

    def __init__(self, base_url: str, ctx, password: str) -> None:
        self.base_url, self.ctx, self.password = base_url, ctx, password
        self._api: AdminApi | None = None
        self._since = 0.0

    def call(self, method: str, path: str, body: object = None):
        if self._api is None or time.monotonic() - self._since > self.REFRESH_AFTER:
            token = kcs._get_admin_token(self.base_url, self.ctx, self.password)
            self._api, self._since = AdminApi(self.base_url, self.ctx, token), time.monotonic()
        return self._api.call(method, path, body)


# ─────────────────────────────────────────────────────────────────────────
# entry point
# ─────────────────────────────────────────────────────────────────────────


def sync(tree: dict, config_dir: Path, repo_root: Path, *, check: bool = False) -> int:
    """`papaia-ctl realm sync [--check]`. 0: in line (or corrected), 1: deviations found
    by --check or Keycloak not reachable, 2: a declaration was refused (nothing changed)."""
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        print("Realm sync skipped: AUTH_PROVIDER is not internal_keycloak.", flush=True)
        from . import restore_compare  # it imports this module

        restore_compare.external_provider(config_dir, clear=not check)
        return sync_external_allowlist(tree, config_dir, repo_root, check=check)
    keycloak = tree.get(kcs._KEYCLOAK_NODE, {})
    try:
        register = layered_register(config_dir)
        from . import (  # they import this module
            addon_azp,
            audit_report_account,
            knowledge_map_access,
            me_area,
            me_connect,
            people_account,
            people_members,
            rag_manager_access,
        )

        modules = load_modules(config_dir, repo_root, root, register.installed_modules())
        pairings, four_eyes_notes = counted_pairings(config_dir, register)
        grants, grant_notes = counted_service_grants(config_dir, register)
        members_confirmed = people_members.confirmed(config_dir)
        from . import paperless_gate_services  # it imports this module

        # Read before the first write: a refused file of admissions changes nothing.
        gate_services = paperless_gate_services.load(config_dir)
        relay_eligible, relay_jwks = _chat_relay_inputs(config_dir, repo_root, pairings)
        plan = build_plan(
            register,
            modules,
            pairings,
            core_audiences=people_account.core_audiences(tree)
            | audit_report_account.core_audiences(tree),
            profile_audiences=core_profile_audiences(config_dir, repo_root, register),
            profile_roles=core_profile_roles(config_dir, repo_root),
            platform_pairings=audit_report_account.platform_pairings(tree)
            + me_area.platform_pairings(tree)
            + rag_manager_access.platform_pairings(tree),
            template_pairs=me_connect.template_pairs(root),
            relay_eligible=relay_eligible,
            relay_jwks=relay_jwks,
            chat_clients=chat_relay.chat_clients(common.cluster_profiles(root)),
            members_confirmed=members_confirmed,
            service_grants=grants,
        )
        plan.notes.extend(four_eyes_notes)
        plan.notes.extend(grant_notes)
        from . import topology  # through render_core it imports this module

        admin_hosts = topology.admin_hosts_value(config_dir, root)
        chat = chat_servers.chat_on(root)
        librechat = rh.chat_settings(tree, config_dir)
        plan.hardening = rh.with_declared(
            rh.load(
                {**root, **keycloak, **({topology.ADMIN_HOSTS_KEY: admin_hosts}
                                        if admin_hosts else {})},  # fmt: skip
                librechat,
                lifetime=delegation_lifetime.stored(config_dir),
                chat=chat,
            ),
            plan.client_addresses,
        )
        if chat and librechat is None:
            plan.hardening.notes.append(rh.CHAT_ADDRESS_UNKNOWN)
        from . import sign_in  # through ingress and gen_override it imports this module

        plan.hardening.sign_in_clients = sign_in.client_ids()
        plan.hardening.sign_out_owned = sign_in.owned_addresses(tree)
        plan.hardening.sign_out, notes = sign_in.installation_targets(tree, config_dir, repo_root)
        plan.hardening.notes.extend(notes)
        for client_id, url in sorted(plan.hardening.sign_out.items()):
            problem = rh.backchannel_problem(url)
            if problem is not None:
                raise rh.HardeningError(f"back-channel logout of {client_id}: {problem}")
        removed = _uninstalled(config_dir, plan)
        _withheld(config_dir, repo_root, root, register, plan)
        from . import federation  # it imports this module

        upstream = federation.load(config_dir)
    except (RealmSyncError, rh.HardeningError, delegation_lifetime.LifetimeError) as exc:
        print(f"Realm sync refused: {exc}. Nothing was changed.", file=sys.stderr, flush=True)
        return 2
    for warning in plan.warnings + lost_audience_warnings(plan):
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    for note in plan.notes + plan.hardening.notes:
        print(f"  {note}", flush=True)

    admin_password = kcs._compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    secret = kcs._compose_value(keycloak.get(SYNC_SECRET_KEY, ""))
    if kcs._unset(secret) or secret.startswith("GENERATE_"):
        print(
            f"Realm sync skipped: {SYNC_SECRET_KEY} is not set in {kcs._KEYCLOAK_NODE}/.env. "
            "Run 'papaia-ctl setup' first.",
            file=sys.stderr,
            flush=True,
        )
        return 1
    base_url, ctx = kcs._admin_connection(root, config_dir)
    try:
        audit = None if check else AuditLog(audit_path(config_dir), new_correlation_id())
    except (RealmSyncError, OSError) as exc:
        print(f"Realm sync refused: {exc}. Nothing was changed.", file=sys.stderr, flush=True)
        return 2
    try:
        with audit or contextlib.nullcontext():
            kcs._wait_for_keycloak(base_url, ctx)
            token, changes, skipped = sync_account_token(
                base_url, ctx, admin_password, secret, audit, apply=not check
            )
            if token is None:
                print(
                    f"Realm check: fail ({len(changes)} deviation(s)); the sync account cannot "
                    "sign in, so the rest of the realm was not compared.",
                    flush=True,
                )
                return 1
            # The name list first: a reconcile that stops must not keep a removed account
            # on it. Accounts are read with the master admin (no view-users for the
            # sync account); a fresh token, the first may have run out meanwhile.
            master = AdminApi(base_url, ctx, kcs._get_admin_token(base_url, ctx, admin_password))
            # Before the name list: a disabled template account is not on it.
            changes += sync_template_users(
                master.call, plan.hardening, apply=not check, audit=audit
            )
            changes += sync_paperless_users(
                master.call, plan, config_dir, apply=not check, audit=audit
            )
            # The approved service accounts beside it (Fidonis/papaia#619).
            changes += paperless_gate_services.sync(
                plan, gate_services, config_dir, apply=not check, audit=audit
            )
            # The group list next to the catalog (RE-14): read with the master admin,
            # who may list groups; no right is added for it.
            changes += sync_platform_groups(
                master.call, config_dir, apply=not check, audit=audit
            )
            from . import restore_compare  # it imports this module

            # Before the first change to roles and clients, which would hide differences.
            restore_compare.after_restore(
                MasterAdmin(base_url, ctx, admin_password).call, plan, config_dir,
                clear=not check,
            )  # fmt: skip
            api = AdminApi(base_url, ctx, token)
            reconciler = _Reconciler(
                api.call,
                plan,
                not check,
                audit,
                keys=keystore(config_dir),
                master=MasterAdmin(base_url, ctx, admin_password).call,
            )
            realm_changes = reconciler.run()
            changes += realm_changes
            skipped += reconciler.skipped
            if realm_changes and not check:
                # The name list once more: the run may have put a new role into
                # papaia-admin (or taken one out), so others hold a Paperless role now.
                changes += sync_paperless_users(
                    MasterAdmin(base_url, ctx, admin_password).call,
                    plan,
                    config_dir,
                    apply=True,
                    audit=audit,
                )
            # The azp allow-list of prefs after the realm: a pairing is released at prefs
            # only once its scope is assigned (and withdrawn on the same run it is revoked).
            changes += me_area.sync_allowlist(
                plan,
                pairings + me_area.platform_pairings(tree),
                config_dir,
                enabled=me_area.enabled(root),
                apply=not check,
                audit=audit,
            )
            # The knowledge map's own list, by the same rule: the chat client and the
            # assigned pairings with mcp-knowledge-map.
            changes += knowledge_map_access.sync_allowlist(
                plan, pairings, config_dir, root=root, apply=not check, audit=audit
            )
            # One list per audience an active add-on declares, by the same rule: the
            # assigned pairings with that audience.
            changes += addon_azp.sync_allowlists(
                plan, pairings, config_dir, repo_root, apply=not check, audit=audit
            )
            # And what papaia-people reads: the confirmed accounts that may list the
            # persons of their module, with the module's roles.
            changes += people_members.sync_allowlist(
                plan, config_dir, apply=not check, audit=audit
            )
            from . import lifecycle_account  # it imports this module

            changes += lifecycle_account.align(
                MasterAdmin(base_url, ctx, admin_password).call,
                keystore(config_dir),
                enabled=lifecycle_account.enabled(tree),
                apply=not check,
                audit=audit,
            )
            changes += federation.align(
                MasterAdmin(base_url, ctx, admin_password).call,
                upstream,
                apply=not check,
                audit=audit,
            )
            changes += people_account.align(
                MasterAdmin(base_url, ctx, admin_password).call,
                keystore(config_dir),
                enabled=people_account.enabled(tree),
                apply=not check,
                audit=audit,
            )
            changes += audit_report_account.align(
                MasterAdmin(base_url, ctx, admin_password).call,
                keystore(config_dir),
                enabled=audit_report_account.enabled(tree),
                apply=not check,
                audit=audit,
            )
            from . import rag_ingest_account  # it imports this module

            changes += rag_ingest_account.align(
                MasterAdmin(base_url, ctx, admin_password).call,
                config_dir,
                enabled=rag_ingest_account.enabled(tree),
                apply=not check,
                audit=audit,
            )
            if not check and audit_report_account.enabled(tree):
                # The inputs of the permission report papaia-audit builds (no secret).
                write_report_inputs(
                    MasterAdmin(base_url, ctx, admin_password).call, tree, config_dir, repo_root
                )
    except (RealmSyncError, sak.KeyFileError) as exc:
        print(f"Realm sync stopped: {exc}", file=sys.stderr, flush=True)
        return 1
    except TimeoutError as exc:
        print(f"Realm sync skipped: {exc}", file=sys.stderr, flush=True)
        return 1
    except urllib.error.HTTPError as exc:
        path = urllib.parse.urlsplit(exc.url or "").path
        print(f"Realm sync failed: HTTP {exc.code} on {path}", file=sys.stderr, flush=True)
        return 1
    except OSError as exc:
        print(f"Realm sync failed: {exc}", file=sys.stderr, flush=True)
        return 1
    if check:
        print(
            f"Realm check: {'fail' if changes else 'ok'} ({len(changes)} deviation(s)).", flush=True
        )
        return 1 if changes else 0
    # The catalog names the approved callers of each entry (`azp`) from the same pairings.
    refresh_catalog(config_dir, repo_root)
    if skipped:
        print(
            f"Realm sync incomplete: {len(changes)} change(s), {len(skipped)} "
            "skipped because an object they name does not exist (see the notes above).",
            flush=True,
        )
        return 1
    if removed:
        try:
            uninstall_journal.done(config_dir, uninstall_journal.REALM, removed)
        except (uninstall_journal.JournalError, OSError) as exc:
            print(f"WARNING: {exc}", file=sys.stderr, flush=True)
    print(f"Realm sync complete: {len(changes)} change(s).", flush=True)
    return 0


def sync_external_allowlist(
    tree: dict, config_dir: Path, repo_root: Path, *, check: bool
) -> int:
    """With an external identity provider there is no realm to bring in line, but the
    `azp` allow-list of `prefs` (Mein Bereich, a mandatory component) still follows the
    confirmed pairings with `papaia-prefs` whose sides are both installed
    (Fidonis/papaia#448): the same pairings, confirmed and, as write pairings, approved by
    a second person, that the realm sync releases with the bundled Keycloak; only the check
    that the realm assigned the scope has no counterpart. It runs on `setup`, on `start`
    and on the add-on commands (both through this module's sync). Whether the
    provider lets the client exchange for the audience is the operator's manual step (the
    checklist of the external provider names each pairing); the core cannot read it, so
    the list is the second lock behind the provider, not a statement that the exchange
    works. The name list of the Paperless gate follows the names the operator keeps in
    `security/paperless-gate-users.yaml` (lib/paperless_gate_users.py, Fidonis/papaia#615).
    The lists of the add-ons' audiences and of the search server (lib/addon_azp.py) follow
    the pairings by the same rule, and the catalog is rendered again, so `azp` of its
    entries names them (Fidonis/papaia#880).
    0: in line (or written), 1: --check found a deviation or a write failed, 2: a
    declaration or the operator's list was refused (nothing changed)."""
    from . import (  # they import this module
        addon_azp,
        me_area,
        paperless_gate_users,
    )

    root = tree.get("", {})
    try:
        plan, pairings = installation_plan(tree, config_dir, repo_root, person_policies=False)
        for warning in plan.warnings:
            print(f"WARNING: {warning}", file=sys.stderr, flush=True)
        # Checked before the first write: a refused operator list changes nothing.
        paperless_gate_users.names(config_dir)
        audit = None if check else AuditLog(audit_path(config_dir), new_correlation_id())
    except (RealmSyncError, OSError) as exc:
        print(
            f"Allow-list of prefs and Paperless name list refused: {exc}. Nothing was changed.",
            file=sys.stderr,
            flush=True,
        )
        return 2
    try:
        with audit or contextlib.nullcontext():
            changes = me_area.sync_allowlist(
                plan,
                pairings + me_area.platform_pairings(tree),
                config_dir,
                enabled=me_area.enabled(root),
                apply=not check,
                audit=audit,
            )
            changes += paperless_gate_users.sync(
                config_dir,
                serves=plan.paperless_roles is not None,
                apply=not check,
                audit=audit,
            )
            # The lists of the add-ons' audiences (and of the search server, lib/addon_azp.py)
            # by the same rule as the list of prefs: the confirmed pairings whose sides are
            # both installed, as the catalog's `azp` names them (Fidonis/papaia#880).
            changes += addon_azp.sync_allowlists(
                plan, pairings, config_dir, repo_root, apply=not check, audit=audit
            )
    except (RealmSyncError, OSError) as exc:
        print(f"Allow-list of prefs and Paperless name list stopped: {exc}", file=sys.stderr,
              flush=True)  # fmt: skip
        return 1
    if not check:
        refresh_catalog(config_dir, repo_root)
    if check:
        print(
            f"Allow-list of prefs and Paperless name list: {'fail' if changes else 'ok'} "
            f"({len(changes)} deviation(s)).",
            flush=True,
        )
        return 1 if changes else 0
    return 0


def installation_plan(
    tree: dict,
    config_dir: Path,
    repo_root: Path,
    *,
    catalog_doc: dict | None = None,
    person_policies: bool = True,
) -> tuple[Plan, list[Pairing]]:
    """The target state of the realm for this installation and the pairings as they count
    (`counted_pairings`), built offline: what `realm sync` assigns, and with an external
    identity provider what the allow lists release. `catalog_doc`: the catalog being
    built, for the audiences an opt-in of the chat relay may name; without it they are
    read from a catalog built here (`_chat_relay_inputs`). `person_policies`: as in
    `build_plan`, False where no client policy is set. RealmSyncError for a
    declaration or a pairings file the realm sync refuses."""
    from . import (  # they import this module
        audit_report_account,
        me_area,
        me_connect,
        people_account,
        rag_manager_access,
    )

    root = tree.get("", {})
    register = layered_register(config_dir)
    modules = load_modules(config_dir, repo_root, root, register.installed_modules())
    pairings, four_eyes_notes = counted_pairings(config_dir, register)
    grants, grant_notes = counted_service_grants(config_dir, register)
    if catalog_doc is None:
        relay_eligible, relay_jwks = _chat_relay_inputs(config_dir, repo_root, pairings)
    elif any(p.client == chat_relay.RELAY for p in pairings):
        try:
            relay_eligible = chat_relay.eligible_entries(
                catalog_doc, chat_relay.attaching(config_dir, repo_root)
            )
            relay_jwks = chat_relay.public_jwks(config_dir)
        except chat_relay.ChatRelayError as exc:
            raise RealmSyncError(f"chat relay: {exc}") from None
    else:
        relay_eligible, relay_jwks = {}, None
    plan = build_plan(
        register,
        modules,
        pairings,
        core_audiences=people_account.core_audiences(tree)
        | audit_report_account.core_audiences(tree),
        profile_audiences=core_profile_audiences(config_dir, repo_root, register),
        profile_roles=core_profile_roles(config_dir, repo_root),
        platform_pairings=audit_report_account.platform_pairings(tree)
        + me_area.platform_pairings(tree)
        + rag_manager_access.platform_pairings(tree),
        template_pairs=me_connect.template_pairs(root),
        relay_eligible=relay_eligible,
        relay_jwks=relay_jwks,
        chat_clients=chat_relay.chat_clients(common.cluster_profiles(root)),
        person_policies=person_policies,
        external_idp=root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak",
        service_grants=grants,
    )
    plan.notes.extend(four_eyes_notes)
    plan.notes.extend(grant_notes)
    return plan, pairings


def refresh_catalog(config_dir: Path, repo_root: Path) -> bool:
    """Render the platform catalog again after the pairings were applied, so `azp` of its
    entries follows them (Fidonis/papaia#880); it is written only when its content
    changed. A catalog that cannot be rendered is a warning here: the realm is in line,
    and the next render names the fault. Returns whether services.json was written."""
    from . import catalog  # it imports this module through the render path

    try:
        return catalog.render(config_dir, repo_root)
    except (catalog.CatalogError, OSError) as exc:
        print(f"WARNING: platform catalog not rendered again: {exc}", file=sys.stderr,
              flush=True)  # fmt: skip
        return False


def _chat_relay_inputs(
    config_dir: Path, repo_root: Path, pairings: list[Pairing]
) -> tuple[dict[str, str], list[dict] | None]:
    """The audiences an opt-in of the chat relay may name and the relay's public keys;
    the catalog is read only when a pairing names the relay."""
    if not any(p.client == chat_relay.RELAY for p in pairings):
        return {}, None
    from . import catalog  # it reaches this module

    try:
        return chat_relay.eligible(config_dir, repo_root), chat_relay.public_jwks(config_dir)
    except (catalog.CatalogError, chat_relay.ChatRelayError) as exc:
        raise RealmSyncError(f"chat relay: {exc}") from None


def write_report_inputs(call, tree: dict, config_dir: Path, repo_root: Path) -> Path:
    """Write the inputs file of the permission report (lib/access_report.py) from the
    realm (master admin, GET only), the pairings, the emergency account's record, the
    delegation lifetime and the recertification period."""
    from . import access_report, audit_report_account, breakglass, me_area  # they import this

    register = layered_register(config_dir)
    try:
        document = access_report.build_inputs(
            call,
            pairings=counted_pairings(config_dir, register)[0]
            + audit_report_account.platform_pairings(tree)
            + me_area.platform_pairings(tree),
            delegations=delegation_lifetime.report(config_dir),
            breakglass_ids=breakglass.recorded_ids(breakglass.record_store(config_dir)),
            period=access_report.period_days(tree.get("", {})),
        )
    except (
        access_report.ReportError,
        breakglass.BreakglassError,
        delegation_lifetime.SettingError,
    ) as exc:
        raise RealmSyncError(f"permission report inputs: {exc}") from None
    return access_report.write_inputs(config_dir, document)


def apply_keys(tree: dict, config_dir: Path, repo_root: Path, module: str) -> int:
    """`papaia-ctl realm keys apply <module>`: register the current key files of the
    module's declared `client_keys` without a full sync. Every declaration is checked
    as for `realm sync` first. A refused key file counts as no key, as there: the keys
    registered for its client are removed, and the other files are applied. 0: applied (or
    nothing to do), 1: Keycloak not reachable, a client not created yet, a key file of the
    module that is not used, or a preferences reader still set up that is no longer
    allowed, 2: a declaration is refused (nothing changed)."""
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        print("Client keys skipped: AUTH_PROVIDER is not internal_keycloak.", flush=True)
        return 0
    if not isinstance(module, str) or len(module) > 64 or not _NAME_RE.match(module):
        print(f"Client keys refused: {module!r} is not a module name.", file=sys.stderr)
        return 2
    keycloak = tree.get(kcs._KEYCLOAK_NODE, {})
    try:
        register = layered_register(config_dir)
        modules = load_modules(config_dir, repo_root, None, register.installed_modules())
        plan = build_plan(
            register,
            modules,
            counted_pairings(config_dir, register)[0],
        )
    except RealmSyncError as exc:
        print(f"Client keys refused: {exc}. Nothing was changed.", file=sys.stderr, flush=True)
        return 2
    for warning in plan.warnings:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    specs = [
        s for _, s in sorted(plan.clients.items()) if s.key_file is not None and s.owner == module
    ]
    # Declared keys of preferences readers the plan does not set up: such a client stays
    # bearer-only (ADR 0046). One the identity provider still has set up needs a full sync.
    idle = sorted(client_id for name, client_id in plan.idle_readers if name == module)
    if not specs and not idle:
        print(
            f"Client keys refused: {module} is not installed or declares no client_keys.",
            file=sys.stderr,
            flush=True,
        )
        return 2
    admin_password = kcs._compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    secret = kcs._compose_value(keycloak.get(SYNC_SECRET_KEY, ""))
    if kcs._unset(secret) or secret.startswith("GENERATE_"):
        print(
            f"Client keys skipped: {SYNC_SECRET_KEY} is not set. Run 'papaia-ctl setup' first.",
            file=sys.stderr,
            flush=True,
        )
        return 1
    base_url, ctx = kcs._admin_connection(root, config_dir)
    try:
        with AuditLog(audit_path(config_dir), new_correlation_id()) as audit:
            kcs._wait_for_keycloak(base_url, ctx)
            token, _, _ = sync_account_token(
                base_url, ctx, admin_password, secret, audit, apply=True
            )
            if token is None:
                print("Client keys failed: the sync account cannot sign in.", file=sys.stderr)
                return 1
            reconciler = _Reconciler(
                AdminApi(base_url, ctx, token).call,
                plan,
                True,
                audit,
                keys=keystore(config_dir),
                master=MasterAdmin(base_url, ctx, admin_password).call,
            )
            clients = reconciler._clients()
            # A client that is not ready does not keep the others from their keys.
            incomplete = False
            for spec in specs:
                current = clients.get(spec.client_id)
                if current is None:
                    print(
                        f"Client keys incomplete: {spec.client_id} does not exist yet; "
                        "run 'papaia-ctl realm sync'.",
                        file=sys.stderr,
                        flush=True,
                    )
                    incomplete = True
                    continue
                # `client_key` writes the whole client: only `realm sync` switches the
                # exchange of a preferences reader on, with its policies and scope.
                if spec.kind == PREFS_READER and (
                    current.get("bearerOnly")
                    or (current.get("attributes") or {}).get(PREFS_READER_MARK) != "true"
                ):
                    print(
                        f"Client keys incomplete: {spec.client_id} is not set up to read "
                        "preferences yet; run 'papaia-ctl realm sync'.",
                        file=sys.stderr,
                        flush=True,
                    )
                    incomplete = True
                    continue
                reconciler.client_key(spec, current)
    except (RealmSyncError, sak.KeyFileError, TimeoutError, OSError) as exc:
        print(f"Client keys failed: {exc}", file=sys.stderr, flush=True)
        return 1
    except urllib.error.HTTPError as exc:
        path = urllib.parse.urlsplit(exc.url or "").path
        print(f"Client keys failed: HTTP {exc.code} on {path}", file=sys.stderr, flush=True)
        return 1
    stale = [
        client_id
        for client_id in idle
        if ((clients.get(client_id) or {}).get("attributes") or {}).get(PREFS_READER_MARK)
        == "true"
    ]
    for client_id in stale:
        print(
            f"Client keys incomplete: {client_id} is still set up to read preferences, which "
            "its pairing, key file or profile no longer allows; run 'papaia-ctl realm sync' "
            "to take it back.",
            file=sys.stderr,
            flush=True,
        )
    refused = [c for c in sorted([*idle, *(s.client_id for s in specs)])
               if plan.clients[c].key_refused]  # fmt: skip
    for client_id in refused:
        # A reader that waits is set up by the sync alone, never by this command.
        again = "run 'papaia-ctl realm sync'" if client_id in idle else "run this command again"
        print(
            f"Client keys incomplete: the key file of {client_id} is not used; fix it and "
            f"{again}.",
            file=sys.stderr,
            flush=True,
        )
    if incomplete or stale or refused:
        return 1
    if not specs:
        print(
            f"Client keys of {module}: nothing to apply before its pairing with "
            f"{PREFS_AUDIENCE} is approved and 'papaia-ctl realm sync' has run.",
            flush=True,
        )
        return 0
    print(
        f"Client keys of {module} applied: {len(reconciler.changes)} change(s).", flush=True
    )
    return 0


def _withheld(
    config_dir: Path, repo_root: Path, root: dict[str, str], register: Register, plan: Plan
) -> None:
    """Set `plan.withheld`, `plan.withheld_accounts` and `plan.standing` from the installed
    add-ons. One left out for what it declares (`held_back`) counts as withheld here."""
    from . import provenance  # it imports this module

    found = provenance.installed(config_dir, repo_root, root)
    names = {name for name, origin in found.items() if origin.refused}
    names |= held_back(config_dir, repo_root, root, register).keys()
    plan.withheld = frozenset(_owner_value(name) for name in names)
    plan.standing = frozenset(_owner_value(name) for name in found.keys() - names)
    plan.withheld_accounts = frozenset(
        account for account in plan.legacy_accounts
        if names and set(register.service_accounts[account].declarers) <= names
    )


def _uninstalled(config_dir: Path, plan: Plan) -> set[str]:
    """Set `plan.uninstalled` from the uninstall journal and return the recorded module
    names it covers. A module installed again keeps its clients."""
    try:
        recorded = uninstall_journal.pending(config_dir, uninstall_journal.REALM)
    except uninstall_journal.JournalError as exc:
        raise RealmSyncError(str(exc)) from None
    owners = {spec.owner for spec in plan.clients.values()}
    names = {name for name in recorded if name not in owners}
    plan.uninstalled = frozenset(_owner_value(name) for name in names)
    return names

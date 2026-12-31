# The realm of an external Keycloak

With `--auth-provider=external_oidc` papAIa signs in at the identity provider of your
organisation. The modules need objects there: clients with their addresses and keys, roles,
the scopes with which one module reaches another for a person (`aud-<audience>`), mappers and
service accounts. In the bundled Keycloak `papaia-ctl realm sync` keeps them. It never touches
an external realm, and a missing piece there does not stop a container: the module answers
every request with 401.

When the provider is a Keycloak realm, `papaia-ctl realm external` compares it with the same
plan the bundled realm gets, shows what is missing and creates it.

```bash
papaia-ctl realm external plan  --client=papaia-setup
papaia-ctl realm external apply --client=papaia-setup
```

| Command | What it does |
|---|---|
| `realm external plan` | Lists what is missing, what differs and what is held back. Writes nothing. Without `--client` or `--user` nothing is compared: it lists everything the installation needs |
| `realm external apply` | Creates what is missing, fills `platform/groups.json` with the realm's groups and writes generated client secrets into the `.env` of their service |
| `realm external export --out=DIR` | Writes the plan as files for an administrator who gives no access (see [Without an access](#without-an-access)) |

`plan` ends with 0 when nothing is missing and 1 otherwise, `apply` with 0 when the realm holds
everything and 1 when something is left, both with 2 when a declaration or an option was
refused. Run `apply` again after you switched a profile on, installed or upgraded an add-on, or
confirmed a pairing, after a module rotated the keys of its client, and when the groups
changed: no access is stored, so nothing here runs by itself.

It needs an issuer of the form `https://<host>/realms/<realm>` that Keycloak serves. For any
other provider the command says so and changes nothing; the checklist of `papaia-ctl setup`
names the objects to create by hand.
On several machines see [A distributed installation](#a-distributed-installation).

## The order of an installation

1. `papaia-ctl setup --auth-provider=external_oidc --oidc-issuer=…`, with `--ca-bundle=FILE`
   when the provider's certificate comes from your company CA.
2. `papaia-ctl pairing confirm`: a pairing confirmed later needs another `apply`.
3. `realm external apply`, then `papaia-ctl setup -y && papaia-ctl start`.
4. For each add-on: `papaia-ctl addon install`, set the realm name in its `.env`
   ([README](../README.md#external-keycloak--external-oidc)), `realm external apply` (it creates
   the clients and reports `waits:` for keys the module has not made yet), `papaia-ctl addon
   start`, and `realm external apply` once more for these keys. Until then the module's sign-in
   fails.
5. Give persons the roles (`work-user`, `flow-member`, `studio-member`, `papaia-admin`, …) in
   Keycloak. No command does it, and without a role a module lets nobody in.

### A distributed installation

The commands are the same and run on the controller, whose configuration directory holds the
settings of every node. No node needs an access to the realm. In step 4, `papaia-ctl start`
follows each `addon start`: it joins the core services to the add-on's network.

```bash
papaia-ctl addon install <name> [--node=NODE]
papaia-ctl realm external apply --client=papaia-setup      # clients, secrets, account keys
papaia-ctl addon start <name> && papaia-ctl start          # hands every node its part
papaia-ctl realm external apply --client=papaia-setup      # the keys the module made
```

`apply` ends with a line `Next:` that names these commands while something is left to do.

- **Secrets.** `apply` writes a generated secret into the `.env` on the controller. The node of
  the service gets it with its next bundle: `addon start` for an add-on, `setup -y` and `start`
  for a core service. The private key of a service account that an add-on on another node
  declares travels the same way.
- **Keys of a module** stay on the node where it made them. `plan`, `apply` and `export` ask
  that node for the public keys. A node that does not answer is named in a warning; its keys
  are reported as `waits:`, a registered key stays, and everything else is done.
- **Where add-ons run.** An add-on that attaches `keycloak` runs on the node of `idp-bridge`
  ([distributed.md](distributed.md#add-ons)). papaia Flow, Studio, Data and Assist also attach
  papaia-audit, which runs on the controller: with them leave `idp-bridge` there, and keep a
  proxy, the model gateway and the chat there as well.
- `papaia-ctl doctor` asks the provider once, from the controller, about the clients of every
  node.

**Sign-out.** Signing out in one module ends the session at the provider. For the others to end
at once, Keycloak calls them at `https://<module>.<domain>/…/backchannel-logout`: its host has to
reach these addresses and trust their certificate, with the bundled proxy's own certificates the
root in `certs/edge-ca.crt` (Keycloak's truststore, `KC_TRUSTSTORE_PATHS`). Otherwise Keycloak logs
`Logout for client … failed`, and the other modules go on until their token is renewed.

## What it never does

The realm serves other systems, so the command only adds:

- It deletes nothing, takes no scope, role or mapper away, and changes neither realm settings
  nor client policies nor the realm's default scopes. The code has no way to send such a
  request.
- What it creates carries the attributes `papaia.managed=true`, `papaia.owner=<module>` and
  `papaia.installation=<id>`, the id of this installation (`installation-id` in the
  configuration directory). Only an object with this id is its own. A second papAIa
  installation in the same realm uses the same names and is told so instead of taking over
  the keys of the first.
- An own object gets the parts it lacks. If a setting of it differs, an administrator changed
  it: it is reported as a `conflict` with the value and stays. Only the public keys of a module
  and the `papaia.*` attributes follow the installation.
- An object with a name papAIa needs that somebody else made is compared as well. What it
  lacks is reported as `held`, what differs as a `conflict`; it stays untouched.

If you registered a client by hand and it is meant for papAIa, name it:

```bash
papaia-ctl realm external apply --client=papaia-setup --adopt=client:papaia-me,client:librechat
```

`plan` and `apply` print the full option. The run then adds the missing parts to these objects:
mappers, scopes, role mappings, and the switch for token exchange if it was never set. What is
set stays, secrets included, and the object gets no mark: it remains yours, and a later run
needs the option again.

### Roles that exist already

A role has no content but its name: whoever holds a role `work-user` or `qdrant-admin` of
another system would be let into papAIa. So a role this installation did not make is reported as
a `conflict`, and without `--adopt=role:<name>` nothing is added that would make it count:

- no composite with it, as the parent or as a member,
- no place in the token scope of a client or a client scope,
- no role of a service account,
- nothing for a client whose tokens carry every role of a person (`librechat`, `litellm`,
  `oauth2-proxy`, `papaia-manager`, and any client made by hand with *Full scope allowed*): such
  a client is not created, and an existing one gets no mapper, scope or token exchange.

Each of these is a `held` line with the role. Look who holds the role, then name it, for example
`--adopt=role:work-user`. It is used from then on and stays yours, without a mark. A later run
without the option reports it again; it adds nothing to it and undoes nothing. Roles you created
by hand from the checklist of `setup` are such roles as well.

The lines of a run:

| Line | Meaning |
|---|---|
| `fail:` (plan), indented (apply) | Missing; created by `apply` |
| `conflict:` | Differs. Change it in Keycloak if papAIa needs it as planned |
| `held:` | An addition held back because of the object named at its end, which somebody else made; `--adopt` releases it |
| `waits:` | Depends on something that is not there: a role, a scope or the key file a module writes at its first start |
| `refused:` | Keycloak refused the request, or somebody changed the client during the run; the other steps went on |

A run that stops half way is completed by the next one.

Keycloak has no request that sets one attribute of a client (the switch for token exchange, a
key). The run therefore reads the client again and sends it back whole, and refuses when it
changed since the run compared it. A change saved in the instant between this reading and the
request would still be lost; do not edit these clients while `apply` runs.

## The access

papAIa holds no credential for the realm and stores none. Create a client in that realm
(never use the administrator of the master realm):

1. *Clients > Create client*, for example `papaia-setup`: *Client authentication* on, only
   *Service accounts roles* on.
2. *Service account roles > Assign role > Filter by clients*, `realm-management`:

| Right | For |
|---|---|
| `view-clients`, `view-realm` | `plan` |
| `manage-clients` | clients, their keys and scopes, client scopes |
| `manage-realm` | roles, their composites and their place in a token scope |
| `manage-users` | the roles of service accounts (Flow declares one with a role) |
| `view-users` | the groups for `platform/groups.json`; part of `manage-users` |

`manage-realm` and `manage-users` are powerful: their holder can give itself further rights in
this realm. Without `manage-realm` create the roles yourself and expect `refused` or `waits`
lines for the rest of that row; everything else is done. Switch the client off or delete it
after the run.

The secret is asked for at the terminal, or read with `--secret-file=FILE`, a file of mode
0600, a pipe such as `/dev/fd/3`, or `-` for standard input:

```bash
papaia-ctl realm external apply --client=papaia-setup --secret-file=/dev/fd/3 3< <(your-vault read …)
```

There is no option that takes the secret itself. `--user=NAME` signs in with an account of the
realm instead (password grant of `admin-cli`, without a second factor). If the Admin API has an
address of its own, name it with `--admin-url=https://…`; the sign-in stays at the issuer.

Every write is one row of the audit log (writer `papaia-ctl/external-realm`) with the host
account that ran the command as the subject and the client of the access as `azp`.

## Without an access

```bash
papaia-ctl realm external export --out=papaia-realm
```

writes `partial-import.json` and `clients-with-every-role.json` for *Realm settings > Action >
Partial import*, one file per client scope and `STEPS.txt` with the order. The command cannot
look whether a role exists already, so the first step is to do that yourself; the second file
holds the clients whose tokens carry every role of a person, for after that check. It holds no secret and no private key; the key pairs of
declared service accounts are made in the configuration directory, their public keys are in the
file. Keycloak's partial import cannot carry:

- client scopes (`kcadm.sh create client-scopes`, before the import: a client that names a
  scope the realm lacks is imported without it),
- the realm roles in the token scope of a client or a client scope,
- the realm roles of a service account,
- composites (left out on purpose, because a member may be a role of somebody else),
- any addition to a client or role that exists already (it is skipped),
- client secrets: Keycloak generates them, and you copy each into the `.env` named there.

`STEPS.txt` names each of these with the values. The imported objects carry the marks, so a
later `plan` or `apply` recognises them.

## What an external realm does not get

- **Client policies.** The bundled realm refuses a token request that names two audiences, binds
  Data's token chain and keeps services away from person-only audiences by client policies. They
  apply to a whole realm and are not set in yours. The allow lists of the modules, which
  papaia-ctl keeps from the confirmed pairings, still apply.
- **Realm settings**: token lifetimes, session limits, brute-force protection, the event types
  that show the last use of a service account.
- **Withdrawal.** When a pairing is revoked or a profile goes off, the allow lists follow at
  once, but the scope stays at the client in Keycloak. The next `plan` names it as a conflict.
- **The core's own service accounts** of the profiles `people`, `audit`, `lifecycle` and of the
  RAG ingester, and with them the features that read the accounts of the realm.
- **The `localai` client**: it admits everyone who can sign in until a browser flow with a role
  condition is bound to it ([Keycloak README](../src/infra/keycloak/README.md)).
- **The rights of `papaia-admin` over accounts**: the manager's page *Users* stays closed.
- **Rotation**: `papaia-ctl service-account rotate` needs the bundled Keycloak.
- **The administration page of agentgateway**: it stays off (`doctor agentgateway_ui`).

`papaia-ctl realm external plan` prints the entries that apply to the installation.

## What `doctor` tells

`papaia-ctl doctor` has no access to the realm. The check `realm` asks the provider's sign-in
page, as a browser without a session would, about each sign-in client of the active profiles
and add-ons: whether it knows the client with its address and gives it every scope of its
confirmed pairings. It warns, and never fails, when the provider refuses one and names it, and
while the group list was never filled.

**Each question leaves a `LOGIN_ERROR` event** in a realm that records events, also when
everything is in order (`login_required`; `invalid_scope` for a missing scope): one per sign-in
client and `doctor` run from the address of this host, and one more per scope when one is
missing. No account is involved. Tell whoever watches these events.

Roles, mappers, resource servers, keys and service accounts cannot be told
without an access; for these run `realm external plan`.

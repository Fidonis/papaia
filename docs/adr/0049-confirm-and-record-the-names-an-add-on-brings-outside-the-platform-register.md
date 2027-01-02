---
adr: 0049
title: Confirm and record the names an add-on brings outside the platform register
status: Proposed
date: 2026-12-22
deciders:
  - marko-boehm
  - WilhelmSebastian
tags:
  - security
  - add-ons
  - identity
supersedes: null
superseded_by: null
---

# 0049. Confirm and record the names an add-on brings outside the platform register

## Context

Module names, realm roles, service accounts and audiences come from the platform naming
register of the kit, which the core carries as a snapshot (`tools/lib/names_register.json`).
An add-on of another publisher cannot bring a name of its own: the realm sync refuses an
unregistered service account or role, and an unregistered audience gets no exchange scope.
Publishers therefore have to put their names, private ones included, into public
repositories and wait for a kit and a core release. In addition, nothing records where an
installed add-on came from, so another add-on may later take the name of an uninstalled
one and find its realm roles and their assignments.

The kit defines the two register formats and their rules (`papaia.catalog-names/1`,
`papaia.names-installation/1`, module `papaia_kit.names.layers`, Fidonis/papaia-kit#125).

Constraints:

- papaia-manager 1.14.0 runs `addon install`, `upgrade` and `uninstall` without a terminal
  and knows no option for names.
- The shell part of an upgrade runs from the installed version.
- papaia-connect runs on the controller only and as a user of its own.
- The manager mounts the configuration directory read-write, as its owner.
- The Compose project of an add-on runs on the host as the add-on declares it.

## Decision

### Layers and rules

Three layers name things: the platform register (kit), one register per attached catalog
(shipped by its publisher as `names.yaml`) and the installation register (the confirmed
names of installed add-ons). Outside the platform register only realm roles `<ns>-<role>`,
service accounts `svc-<ns>-<purpose>` and audiences `mcp-<ns>[-<surface>]` exist, where
`<ns>` is a module name of at most 40 characters that does not start with `papaia`, `svc`,
`mcp` or `aud` and does not overlap a taken name at a hyphen boundary. Taken are the
platform register, the module prefixes of the kit, the components of the compatibility
matrix, the add-ons that serve a platform audience, the services and profiles of the core,
the namespaces of other catalogs and installed add-ons, and the held names of uninstalled
ones. A platform audience and the add-ons that may serve it never come from catalog or
installation data.

An add-on from a catalog with a register names only what that register gives its module.
Without a register, and from a directory, its namespace is its module name.

The core reads both formats itself (`tools/lib/name_layers.py`), because the vendored kit
release does not carry the module yet. A test compares the two readers as soon as it does.
Exchange scopes are still built by the kit's `exchange_scope()` only.

### Catalogs are core state

`papaia-ctl catalog add | confirm | refresh | detach | list` manages attached catalogs.

- The identity of a catalog is its normalised URL, or its directory for a local one, plus
  the fingerprint of its publisher key. It is never the display name. A directory is a
  weak identity: it says nothing about who wrote its content. An add-on whose names are all
  platform names, from the platform catalog or a directory, has the identity `platform`.
- The platform catalog is recognised by its URL, which the core holds.
- A catalog register is accepted as a whole or not at all. Its `serial` never goes back.
  Changed namespaces, publisher, contact or key need a new confirmation; a confirmed new
  key moves the records of the old identity to the new one. For a catalog without a key a
  refresh records the commit and shows every change of its entries. A refresh and an
  `addon install` or `upgrade` exclude each other.
- `detach` is refused while an add-on of the catalog is installed; afterwards its
  namespaces stay held for that identity.
- The core fetches Git catalogs itself, over `https` or `ssh`, into a copy only it writes;
  local catalogs are copied there and deployed from the copy. A URL that carries a password
  or a token (`https` takes no user information at all) and a value that starts with `-`
  are refused, arguments follow `--`, submodules and hooks stay off, links that leave the
  tree are refused and size is limited. Credentials are taken from the environment of the
  host and reach neither state, log nor audit.
- A signature is verified the way the suite's bill of materials is (ECDSA P-256 by
  `openssl`). A catalog accepted with a key stays signed. The signature says who published
  the names; it does not authenticate add-ons or images.

### Confirmation

An add-on needs no confirmation when the platform register lists every name it declares, or
it declares none, and it comes from the platform catalog or from a directory. Existing
installations and papaia-manager 1.14.0 keep working.

Any other add-on shows its source, its content hash and its names (roles, including what
`<ns>-admin` adds to `papaia-admin`, service accounts with roles and audiences, audiences
with the effects of their tools) and images. The operator confirms them interactively or
with `--accept-names=<hash>`. The hash covers all of that and the commit of the catalog
register, and it is computed again right before deploying. `-y` does not confirm names.
Without a terminal and without the option the command stops before the first change and
prints the hash. This applies to `addon install`, `upgrade` and `rollback` and to the
add-on stages of `papaia-ctl upgrade`, which collect it before anything changes. These
confirmations are not part of the state of a run: `upgrade --resume` asks again.

The content hash covers what an add-on ships. For a Git catalog it is the commit, and the
files that are deployed are checked against its tree; for a local catalog and a directory
given by path it is taken over every shipped file. `.env` files and the data directories of
the add-on, which change at run time, are left out. A change after the confirmation makes
the deploy refuse, also where a restore starts the add-on. Of an add-on with names of its own,
or from a catalog other than the platform catalog, what it is read from (manifest, Compose
file, `.env.example`, client exports and the files the manifest and the Compose file name) lies
outside the data directories, what the Compose file includes, extends or builds from lies within
the add-on, and no link leads into a data directory or out of the add-on.

An upgrade or a rollback never moves an add-on from one strong identity to another.
`platform` and a weak identity may change, with a confirmation. A catalog cannot claim a
namespace that overlaps the module name of an installed add-on of another source, so an
add-on does not move in place to a catalog that claims its names: it is uninstalled and its
name released (`papaia-ctl addon forget`) before that catalog is attached.

An add-on in an older copy of a catalog keeps what that copy was accepted with: whether it
was the platform catalog and its name register, as far as the catalog still claims those
namespaces.

### What no catalog or installation entry grants

Neither layer grants token exchange, chain-holder status, a platform role, a platform
audience, realm-management roles or `trust: platform`. A service account of an add-on holds
roles of its own module and `prefs-read` only and names audiences of its own namespace
(and, since ADR 0060, foreign ones the operator granted it). An
attached catalog other than the platform catalog may not bring an add-on named like a
module of the platform register, a component of the compatibility matrix or an add-on that
serves a platform audience. No add-on at all takes the name of a module of the core's
profiles (`papaia-connect`, `papaia-manager`, `papaia-me`, `papaia-rag`, `papaia-work`),
declares a name the naming register gives one of them or exports one of its clients.

The Keycloak client exports of an add-on name only clients of its own module or of a
platform audience it serves, and grant nothing this record keeps from the two layers:

- For every add-on, also one without `exposes`, and for managed and manual exports alike, the
  `clientId` of an export of module `<m>` is `<m>`, `<m>-*`, `mcp-<m>` or `mcp-<m>-*`, where the
  longest matching module name wins, or is the client of a platform audience the core lists
  the add-on as serving. It is otherwise never a client of the core or of Keycloak, a `svc-`
  name or a client the platform register gives to another module. `addon install` and
  `upgrade` refuse another export, a rollback warns, and the client sync leaves it out.
- An add-on with names of its own, or from a catalog other than the platform catalog, exports
  a client only with `fullScopeAllowed: false`, without a service account, authorization
  services, token exchange, authentication flow overrides, `papaia.*` attributes or client
  scopes beyond those Keycloak
  brings, and with no protocol mapper other than the realm role, user property, user
  attribute, group membership and full name mappers. No mapper writes `aud` or `azp`, and only
  the realm role mapper writes `realm_access` or `resource_access`.

These rules bound what names and declarations get in the realm. They do not contain the
containers of an add-on: whoever installs one vouches for its Compose project.

### State and drift

State lies under `$PAPAIA_CONFIG_DIR/security/`, is replaced atomically under a lock and
leaves an audit row with its hash:

| Path | Content | Mode |
|---|---|---|
| `names/names-installation.json` | confirmed names | 0644, folder 0755 |
| `names-tombstones.json` | held names of uninstalled add-ons | 0600 |
| `addon-provenance.json` | source, content and names of installed add-ons | 0600 |
| `addon-clients.json` | imported clients an uninstall still has to delete | 0600 |
| `catalogs/` | accepted state per catalog | 0700 |

papaia-connect mounts `security/names/` read-only and nothing else of `security/`, which
also holds private keys. A state file that is a link, writable by group or others or of
another account is refused. This does not separate the files from a process that owns the
configuration directory, the manager included.

The realm sync reads the confirmed register and never takes names from a manifest. An
add-on whose declarations no longer match keeps its realm objects as they are, gets
nothing new and is reported; it is not left out of the plan, which would delete them. A
register that cannot be read, or is missing although a confirmation is recorded, stops the
sync.

### Existing installations

A migration records where each installed add-on came from. It runs in the apply phase of
the new version, also on `--resume`, and the first command that needs a missing record
writes it. A missing record never stops an add-on whose names are all platform names. The
upgrade preflight only reads; it refuses a target release that registers or reserves a name
an installed add-on already holds, which would otherwise make the sync refuse the
installation register. It runs in the installed release, so it reads the register and the
matrix of the target; a service or profile name that only the target adds is refused by the
realm sync after the upgrade.

### Uninstall, held names and forget

Uninstall leaves no client or service account of the add-on in the realm and keeps the
module name held for the identity it was installed from. It lists the realm roles of the
module with their assignments and deletes them after confirmation; without a terminal it
keeps them unless `--delete-roles` is given, and the list gives numbers of users, groups and
containing roles, not their names. It deletes only what it listed: where the roles cannot be
listed, `--delete-roles` stops before anything changes, for an upgrade and a rollback too.
Only roles the core manages for the module
and no other installed module declares are touched, and a deletion that cannot run stays
recorded.

An upgrade or a rollback to a version that no longer declares or names a role lists it with
its assignments before anything changes and deletes it, once the new version runs, after
confirmation: an answer on a terminal or `--delete-roles`, never `-y`. Without it the role
stays, a module admin role only leaves `papaia-admin`, and the command says so. A role is
deleted only when a register gives it to the module (the platform register or the
installation register; the mark in the realm or a manifest alone is not enough), the core
created it for the module and no installed module, core profile or pairing needs it and
no uninstalled add-on holds it. The pairings of the module itself count, because the module
stays. The deletion reads the
registered version again, so a version that never took the place deletes nothing, and a
failed recreate deletes nothing either. Roles go only after the containers were recreated or
where the add-on is known to be stopped; a distributed installation keeps them, because the
add-on's containers run on a node.

The same strong identity may install the module again. Another identity, or a weak one (a
directory), needs `papaia-ctl addon forget <module>`. It first checks that the realm holds
nothing of the module, then removes the module's configuration and its bindings in
papaia-connect, through the removal that service offers, marks the hold as lifted and
leaves an audit row. The core never writes into the database of papaia-connect. A release
of papaia-connect that takes accounts of installed add-ons has to offer that removal;
`forget` refuses a module with a service account only where papaia-connect takes such
accounts and offers no removal.

A restore brings the realm back as it was at the restore point, so a name held there is
held again, also when it was released since. Otherwise the newer record counts, as does the
higher accepted catalog serial.

The first realm sync after a restore of the configuration directory or of Keycloak's
database compares the installation register, the held names and what the installed add-ons
declare with the realm, before it changes roles or clients: a role it creates again would otherwise
hide that its assignments are gone. It reports add-on names the core has no record of,
recorded names the realm lacks and objects of an uninstalled add-on whose name is held, and
deletes and creates nothing because of the report.

### Contract generation

Bringing names of its own is contract generation 30. An add-on that does so declares it, so
that an older core refuses it at the compatibility gate instead of in the realm sync.

### Where this differs from the issues

- The record is 0049; the issues say 0048, which is taken.
- A migration writes the provenance of existing installations, not the preflight (#902).
- Drift keeps the realm objects of an add-on instead of skipping the add-on (#902).
- The installation register lies at `security/names/names-installation.json`, and
  papaia-connect mounts `security/names/` only, not `security/` (#902).
- The lists of add-ons that serve a platform audience stay in the core until the kit
  register carries them (#902).
- Without a terminal an uninstall keeps the realm roles unless `--delete-roles` is given
  (#903).
- `forget` removes bindings in papaia-connect only through a removal that service offers,
  and keeps the lifted hold as a record (#903).
- An upgrade or rollback deletes the roles the version drops only after confirmation, and
  the add-on stages of `papaia-ctl upgrade` keep them (#903).
- The comparison after a restore also takes the held names and the declarations of the
  installed add-ons, and it only reports (#903).

## Consequences

- **Positive**: any publisher can ship add-ons without a kit or core release, names are
  seen and confirmed by the operator, and the module name of an uninstalled add-on that has
  names of its own, or comes from another catalog than the platform's, stays with its
  source until the operator releases it.
- **Negative**: papaia-manager 1.14.0 cannot install an add-on with names of its own; the
  core carries a second reader of the two formats until the kit release does; an uninstall
  without a terminal leaves roles behind until they are deleted explicitly. An installed
  add-on with an audience the register does not list keeps running, but its next upgrade
  needs the confirmation and fails if the name breaks the rules.
- **Neutral**: `AUDIENCE_ADDONS` and the other platform lists stay in the core until the
  kit register carries them (Fidonis/papaia-kit#124).

## Alternatives considered

- **Put every publisher's names into the platform register**: each publisher would wait for
  releases, and private names would be public.
- **Vendor the kit module first**: ties the core work to an unreleased kit; the formats are
  small enough to read in the core and compare in a test.
- **Confirm names without namespaces**: two publishers could claim names that collide only
  later.
- **Identify a source by display name or path**: either can be taken by anyone who can
  write it.
- **Fill in provenance in the upgrade preflight**: a preflight, also a dry run, must not
  change state.

## References

- ADR 0002 (contract generations), ADR 0008 (add-on snapshots)
- Fidonis/papaia#900, #901, #902, #903
- Fidonis/papaia-kit#124, Fidonis/papaia-kit#125
- Fidonis/papaia-connect#28, Fidonis/papaia-manager#338

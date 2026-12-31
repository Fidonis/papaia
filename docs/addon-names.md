# Source and names of an add-on

An add-on can bring realm roles, service accounts and token audiences that the platform
register does not list, and it can come from an attached catalog
([attached-catalogs.md](./attached-catalogs.md)). `papaia-ctl` registers such an add-on only
once the operator has seen what it brings and confirmed it, keeps what was confirmed, and
starts the add-on only as it was confirmed
([ADR 0049](./adr/0049-confirm-and-record-the-names-an-add-on-brings-outside-the-platform-register.md)).

An add-on whose names the platform register all lists, installed from a directory or from the
platform catalog, installs and upgrades as before, without a question.

## Confirming

`addon install`, `addon upgrade`, `addon rollback` and the add-on stages of `papaia-ctl
upgrade` show the source, the content hash, the roles (and which of them `papaia-admin`
gets), the service accounts, the audiences with the effects of their tools, and the images.

- On a terminal the command asks for a confirmation.
- Without a terminal it changes nothing, exits with 4 and names the hash to pass with
  `--accept-names=<hash>`. For `papaia-ctl upgrade` the option is
  `--accept-names=<add-on>=<hash>`, once per add-on.
- `-y` does not confirm names.
- `papaia-ctl upgrade --resume` does not keep the confirmations of the add-on stages: it asks
  again, and without a terminal needs `--accept-names` once more.

```bash
papaia-ctl addon install acme --path=/srv/addons/acme --dry-run
papaia-ctl addon install acme --path=/srv/addons/acme --accept-names=sha256:...
papaia-ctl addon install acme --catalog=addons
```

`--dry-run` shows what would be asked and changes nothing; `--dry-run --json` prints it for a
program. `addon upgrade --dry-run --json` carries the same under `names`.

An add-on that was installed before 1.15.0 with a name the platform register does not list
keeps running; its next install or upgrade asks for the confirmation.

The hash covers the source, the content, the names with what they grant and the images as the
Compose file names them. A new version of the same add-on is confirmed again.

## What is refused

- A move to another source: an add-on installed from a catalog does not upgrade from another
  catalog or from a directory. Uninstall it and release its name with `papaia-ctl addon
  forget`. An add-on installed from a directory may move to a catalog, with a confirmation;
  a catalog whose namespaces take in the module name of an installed add-on cannot be
  attached.
- From a catalog other than the platform catalog: an add-on named like a module of the
  platform.
- A name held for an uninstalled add-on of another source.
- An add-on with a name of its own that serves a platform audience the register does not give
  it by name, such as `mcp-wiki` or `mcp-mssql`.
- A role, service account or audience the platform register gives to someone else.
- `papaia-connect`, `papaia-manager`, `papaia-me`, `papaia-rag` and `papaia-work` are modules
  of the core: no add-on takes one of these names, declares a role, service account or
  audience the register gives them, or exports one of their clients. This holds for every
  add-on.
- An add-on with names of its own, or from another catalog, that the content hash would not
  cover: its manifest, Compose file, `.env.example`, a client export or a file the manifest or
  the Compose file names lies in a data directory; the Compose file includes, extends or builds
  from a path outside the add-on; or a link leads into a data directory or out of the add-on.

## Start

A confirmed add-on starts only while its files are what was confirmed. Changed files are
refused by `addon start`, `start` and `restore`, which reports the add-on as failed and goes
on with the others; `addon install` with the same directory shows the add-on again. `.env`
files and the directories the Compose file mounts writable inside the add-on are not part of
the content.

Of a confirmed add-on whose files changed, the realm sync and the client sync take no role,
service account, audience or client from the manifest: they plan its confirmed names only,
leave its service accounts, clients and token scopes as they are and say so. The chat opt-in
list, the pairing catalogue and the audience allowlists still follow the current manifest.

## Client exports

This applies to every add-on. A Keycloak client an add-on exports
(`integration.keycloak.clients`) is one of its own module, `<module>[-...]` or
`mcp-<module>[-...]`, or the client of a platform audience the add-on serves. A client of
the core, of Keycloak or of another owner is refused at install and upgrade, and the client
sync leaves it out.

An add-on with names of its own, or from another catalog, exports a client only with
`fullScopeAllowed: false` and without a service account, authorization services, token
exchange, authentication flow overrides, `papaia.*` attributes or client scopes beyond those
Keycloak brings. Its protocol
mappers are of the types realm role, user property, user attribute, group membership or full
name. No mapper writes `aud` or `azp`, and only the realm role mapper writes `realm_access`
or `resource_access`.

## For add-on publishers

- Declare `requires.addon_api: [30]` when the manifest declares a name the platform register
  does not list. An older core then refuses the add-on.
- Name own roles `<namespace>-<role>`, service accounts `svc-<namespace>-<purpose>` and
  audiences `mcp-<namespace>[-<surface>]`. Outside a catalog with a name register the
  namespace is the module name.

## Roles a new version drops

An `addon upgrade` or `addon rollback` to a version that no longer declares or names a realm
role lists the role with the users and groups that hold it, before anything changes; without
a terminal the list gives their numbers only. With `--delete-roles`, a command that cannot
list the roles stops before it changes anything. The role is
deleted, with all its assignments, once the new version runs, and only after confirmation:
an answer to the question on a terminal, or `--delete-roles`. `-y` does not confirm it.
Without confirmation the role and its assignments stay and the command says so. A deletion
cannot be undone; neither the restore point of an upgrade nor `addon rollback` brings the
assignments back. `addon upgrade --dry-run` names the roles.

A role is deleted only when the platform register or the installation register gives it to
the add-on, the core created it for the add-on, and no installed module, core profile or
pairing declares or names it, the add-on's own pairings and the `required_roles` of
knowledge sources included. A role that an uninstalled add-on holds stays as well.
`--delete-roles` does not go with `--no-restart`. Roles go only once no container of the
version before can be left: after the containers were recreated, or where the add-on is
known to be stopped; otherwise they stay. `rollback --restore-data` keeps them as well when
not everything was restored, or when a container of a service that only the newer version
has still runs. A distributed installation keeps them and refuses `--delete-roles`. The
add-on stages of `papaia-ctl upgrade` keep the roles. Where an external identity provider
is configured, the command names them and deletes nothing.

A deletion ends when its audit row cannot be written; the roles not yet deleted stay, and the
command warns, also where the missing row is that of the last role deleted. A run
that is cut off after the new version took over, and before the deletion, does not offer
the roles again: delete them in the Keycloak admin console, or with the add-on
(`addon uninstall --delete-roles`).

## After a restore

The first realm sync after a restore of the configuration or of Keycloak's database reports
where the add-on names differ, before it changes roles or clients: add-on names in the realm that no
record of the core knows, recorded or declared names the realm lacks, and objects of an
uninstalled add-on whose name is held. It only reports; nothing is deleted because of it.
A role the sync creates again has no assignments. After `papaia-ctl realm sync --check` the
report comes again with the next sync.

## State

| Path under `$PAPAIA_CONFIG_DIR` | Content |
|---|---|
| `security/names/names-installation.json` | the confirmed names of installed add-ons |
| `security/addon-provenance.json` | source, content and names of each installed add-on |
| `security/addon-files-confirmed.json` | files confirmed for a module of the suite that no bill of materials lists ([architecture](architecture.md), "Names of the suite") |

Both are written by `papaia-ctl` only, with a row in the audit log per write. The upgrade to
1.15.0 records the installed add-ons; it asks for no confirmation. From 1.15.0 on, `papaia-ctl
upgrade` stops in its checks when the register or the compatibility matrix of the new release
takes a name an installed add-on holds.

Docker creates a missing bind mount source as root. Where `security/names/` was made that
way, an add-on with names of its own is refused before any change until the folder belongs to
the account that runs `papaia-ctl` again; the message names the `chown`.

A run as root does not write into a configuration folder that group or others can write to.
An add-on that needs a confirmation is then refused until `chmod go-w` has been applied to
the folder the message names; any other add-on installs with a warning and without a record.

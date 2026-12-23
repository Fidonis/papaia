# Attached add-on catalogs

An add-on catalog is a Git repository or a directory with add-ons. `papaia-ctl catalog`
attaches catalogs to the installation and keeps them as state of the core
([ADR 0049](./adr/0049-confirm-and-record-the-names-an-add-on-brings-outside-the-platform-register.md)).
It is a different thing from the [platform service catalog](./architecture.md), which
`papaia-ctl catalog render` and `catalog ceiling` work on.

```bash
papaia-ctl catalog add https://git.example.org/acme/addons.git --key=acme.pub
papaia-ctl catalog list
papaia-ctl catalog refresh            # fetch every attached catalog again
papaia-ctl catalog confirm addons     # accept what a refresh would not apply on its own
papaia-ctl catalog detach addons
```

## What a publisher ships

A publisher that brings names of its own puts a name register `names.yaml`
(`papaia.catalog-names/1`) at the root of the catalog. It claims one or more namespaces,
and every role (`<ns>-<role>`), service account (`svc-<ns>-<purpose>`) and audience
(`mcp-<ns>[-<surface>]`) lies in them. A catalog without it claims nothing.

To sign the register, publish the public key (ECDSA P-256) out of band and put the
signature next to the file:

```bash
cosign sign-blob --key cosign.key --tlog-upload=false --yes \
    --output-signature names.yaml.sig names.yaml
```

The operator registers that key with `--key`. A catalog accepted with a key stays signed:
a refresh without a valid signature is refused. The signature says who published the
names; it does not authenticate add-ons or images.

## Attaching

`catalog add` shows the publisher, the claimed namespaces, the names and the key, and asks
for a confirmation. Without a terminal, or with `--json`, it stops with exit code 4 and
names the hash to pass with `--accept=<hash>`; the hash covers the source, the ref, the
content and the register. `-y` does not confirm names.

It refuses a namespace that overlaps a name of the platform or the core, another attached
catalog, an installed add-on that is not from this catalog, or a name still held for an
uninstalled add-on. It names short namespaces and claims broader than the names they
carry.

The source is an `https` or `ssh` URL, or a directory. A URL carries no password or
token. Credentials come from the host: its Git credential helpers, its SSH keys and
configuration, or a token in an environment variable named with `--token-env` (only the
name of the variable is stored). `--ref` picks a branch, tag or commit.

The catalog of the platform's own add-ons (`Fidonis/papaia-addons`) is recognised by its
address. With a `--ref` that names a commit hash or the ref of a pull request it is
attached like any other catalog, since others than its publisher can supply those under
the same address.

A directory is copied by the core and says nothing about who wrote its content, so it is
a weak identity: after `detach`, or after an add-on of it was uninstalled, the names stay
held until `papaia-ctl addon forget` releases them. `refresh` and `confirm` check the
directory again: one that became a link, or holds the configuration of the installation by
now, is not read.

## Refresh and confirm

`catalog refresh` fetches again and applies what needs no confirmation: new content and
changed entries with a higher `serial`, which it lists. It changes nothing and exits with
4 when namespaces, publisher or contact changed. `catalog confirm <name>` shows the change
and asks. A new publisher key or another ref is given to `confirm`:

```bash
papaia-ctl catalog confirm addons --key=new.pub
papaia-ctl catalog confirm addons --ref=releases/2.0.0
```

A confirmed new key is a new identity; what was recorded for the old one moves to it. A
register never goes back to a lower `serial`, not after `detach` and `add` either.

## Installing from a catalog

`papaia-ctl addon install <add-on> --catalog=<name>` installs from the accepted copy, and
`addon upgrade <add-on> --catalog=<name>` moves to the copy a refresh accepted. What the
operator confirms then is described in [addon-names.md](./addon-names.md).

## Limits and safety

Git runs without hooks, submodules, filters or line-ending conversion, and only over
`https` and `ssh`. A catalog holds at most 3000 files and 1000 folders, 16 MiB per file
and 64 MiB in total; a download is limited to 128 MiB. Links that leave the catalog are
refused. `.env` files are not copied.

## State

| Path under `$PAPAIA_CONFIG_DIR` | Content |
|---|---|
| `security/catalogs/<name>.json` | what was accepted last: source, identity, key, content, names |
| `security/catalogs/<name>.files/` | the files of each accepted content with their hashes |
| `security/catalogs/_serials.json` | the highest accepted `serial` per identity |
| `catalogs/<name>/<content>/` | the core's own copy of that content |

Every change leaves an audit row with a hash. Copies are never removed or replaced, since
an installed add-on runs from one and may keep data in it; remove them by hand once
nothing is left in them.

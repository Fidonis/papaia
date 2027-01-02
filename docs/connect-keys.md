# The key service of the connection registry

The connection registry seals every stored credential with a data key of its own and wraps that
key with a master key. With the default provider the master key is a file in the volume
`connect-keys`, next to the database and in the same backup. The optional profile
`connect-keyservice` runs [OpenBao](https://openbao.org/) beside the registry and moves the master
key, and the key of the registry's journal, into its Transit engine. The decision and its
alternatives: [ADR 0062](adr/0062-run-a-key-service-next-to-the-connection-registry.md).

- [What it protects, and what it does not](#what-it-protects-and-what-it-does-not)
- [Switching it on](#switching-it-on)
- [The first set-up, as a ceremony](#the-first-set-up-as-a-ceremony)
- [After every restart](#after-every-restart)
- [The tokens](#the-tokens)
- [Lost shares, a lost token, a new root token](#lost-shares-a-lost-token-a-new-root-token)
- [Rotating the master key](#rotating-the-master-key)
- [Backup and restore](#backup-and-restore)
- [Why the store is unsealed by hand](#why-the-store-is-unsealed-by-hand)
- [Switching it off](#switching-it-off)
- [Commands and settings](#commands-and-settings)

## What it protects, and what it does not

| A thief who has | Opens the registry's credentials? |
| --- | --- |
| a copy of the host's disk, or of the volumes, while the store is sealed | No: the database holds credentials sealed with data keys, the store holds those keys' master key encrypted under the shares. |
| a backup of the installation | No: it holds the store's volume, sealed, and the database; the shares are not in it. |
| the key shares, without the disk or a backup | No. A quorum of the shares opens a store only together with its data. |
| root on the running host while the store is unsealed | **Yes.** Root reads the memory of the unsealed store, the registry's token file and the recovery token. The key service does not stop the operator of the host. |
| the registry's token file | Only what the registry's policy allows: encrypt and decrypt with the two keys of the registry from inside the stack network, never the key itself. The token can be revoked at once. |

The keys of the registry cannot be exported: the policy of its token has no `export`, no `rotate`
and no other key.

## Switching it on

The profile is for a **new installation**:

```sh
papaia-ctl setup --connect --connect-key-service
papaia-ctl start
```

It needs the profile `connect`. The registry has one CA file for everything it trusts (its
variable `SSL_CERT_FILE` replaces the default roots), so the core writes one that holds the platform
CA and what the registry trusts for its identity provider: with the bundled Keycloak its CA (or the
edge CA's bundle); with an external provider the public roots of the registry's image, which a
throw-away container of the pinned image prints once (it needs Docker and, the first time, the
network), and the company roots of the platform's trust bundle (`setup --ca-bundle=FILE`), so a
provider with a private CA works too. `doctor key_service` fails while that file is missing.

**What that file means.** The registry's one variable `SSL_CERT_FILE` replaces its default roots, and it
applies to **every** outbound TLS call of the registry, not only to the key service and the identity
provider. With an external provider the file holds the public roots of the registry's image (its system
file, 148 certificates in the pinned image), the company roots you imported with `setup --ca-bundle`, and
the platform CA. Before the key service the registry used the root set that its HTTP library bundles,
which is close to, but not guaranteed equal to, the image's system file. The platform CA in the file is
acceptable because its key lies on the same host as the registry and the key service: whoever has it can
already act as both. The core reads the image's file once per image digest with a container that never
pulls (`--pull never`, no network, no new privileges) and writes it only when every block parses as an
X.509 CA certificate and the output is at most 1 MiB and 400 blocks; a leaf certificate, a key, any other
text or one block that fails refuses the whole output. `start` pulls the registry's image before that step
for an external provider; if it cannot, the file is missing and the check says so.
A limit: if a later registry image carried a single root without basic constraints, the whole file would be
refused, not that one root, and `doctor key_service` would report the missing file. `setup` sets `CONNECT_KEY_PROVIDER`,
`CONNECT_OPENBAO_URL` and `CONNECT_OPENBAO_TOKEN_FILE` in `infra/connect/.env`; do not edit them.

The registry cannot change its key provider over stored data: it stops with "keys missing".
`setup` refuses the switch when the registry has run here with key files, and says so before
it changes anything. The signal it reads is the Docker volumes of the project: the registry
creates `<project>_connect-db` and `<project>_connect-keys` on its first start, so either one
means it has run with the provider `file`. It cannot see into the database, so a registry that
started once and stored nothing is refused too. If that registry holds nothing you need,
`papaia-ctl stop`, remove the two volumes named in the message (this deletes its data), and
run `setup` again.

`setup --no-connect-key-service` and `setup --no-connect` are refused while the store exists
([Switching it off](#switching-it-off)).

## The first set-up, as a ceremony

Plan it with the people who will hold the shares. Five shares are made and any three open the
store (`--shares`, `--threshold`; a threshold of 1 with more than one share is refused).

| Who | Holds | Must not |
| --- | --- | --- |
| The operator at the terminal | the shares for the minutes of the ceremony, the initial root token | keep any of them; he runs the commands |
| Five share holders, different people | one share each, written down and kept in a safe place of their own | hold two shares, photograph them, send them by mail or chat |
| The owner of the configuration directory | the recovery token (a file, mode 0600), the registry's token (a volume) | hand them on |

1. `papaia-ctl start`. The key service comes up sealed and uninitialised. The registry reads its
   token file when it starts and stops without one, so `start` first puts a placeholder there; the
   registry runs and refuses every operation on a credential with a key error until step 4.
2. `papaia-ctl connect-keys init` in a terminal. It prints the five shares and the initial root token
   **once**. Each holder writes down his share. The command writes them to no file, no log and no
   audit row, and refuses without a terminal. It refuses on an initialised store and cannot show the
   shares again. **A recorded terminal session is a terminal**: no screen or session recording
   (`script`, `tmux` logging, a terminal's scroll-back log, a remote-support tool), no shared screen and
   no one looking over a shoulder may be active while the shares are shown. They appear once; clear the
   scroll-back afterwards.
3. `papaia-ctl connect-keys unseal`. Three holders type their share in turn, without echo; the
   terminal is handed over, not the shares.
4. `papaia-ctl connect-keys bootstrap`. It asks for the root token (hidden), which the operator
   types from step 2. It then enables the Transit engine, writes the two policies, makes the
   master key and the journal key, issues the registry's token into its volume (mode 0400,
   readable by the registry's user only), issues the recovery token, revokes the root token, and
   restarts the registry, which reads its token only at its start. A repeated run checks every step
   and changes nothing that is in place.
5. `papaia-ctl connect-keys status`. It says the store is unsealed. The registry opens
   credentials from now on.

Write down who holds which share (by name and number, never the share).

## After every restart

The store is sealed after every restart of the host or of the container. That is the design: the
master key is in no file.

- `papaia-ctl start` does not wait for it and does not fail because of it. It ends with a line
  `WARNING: The key service is SEALED ... unseal it with 'papaia-ctl connect-keys unseal'`.
  `papaia-ctl doctor key_service` and `connect-keys status` say the same.
- The registry runs. It does not ask the key service when it starts. While the store is sealed
  every operation that needs a credential fails with its key error, and it recovers on its own
  after the unseal; nothing is restarted.
- `papaia-ctl connect-keys unseal` asks for shares until the store is open. Three holders have to be
  reachable after every restart of the host: plan the patching of the host with them.
- The alert `core/key-service` (see [alerting.md](alerting.md)) fails when the store has been sealed
  for more than `CONNECT_KEYSERVICE_SEALED_MINUTES` (default 15), so an unnoticed restart reaches
  the operator's mail.

## The tokens

- **The registry's token** (periodic, period 30 days, policy `connect-registry`) is the only way the
  registry authenticates. The pinned registry release reads it once and does not renew it, so the
  core does: `papaia-ctl connect-keys renew`, every `papaia-ctl start` (while the store is open) and the
  alert check `core/key-service` renew it when a third of its period (ten days) is left. **Something
  must run that check regularly**: the timer of [alerting.md](alerting.md) (`checks timer enable`) or
  your own scheduler that runs `checks run` (or `connect-keys renew`); it does not run on a distributed
  installation. Without one the token lapses after 30 days without a `start`, and the registry is cut off
  from every stored credential. `doctor key_service` warns while no timer is active, no `checks run`
  was seen in the last 15 minutes and no `connect-keys renew` succeeded in the last two days (`renew`
  writes the time of its last successful run into the state file, so a daily cron entry
  `papaia-ctl connect-keys renew` satisfies it), and fails when the token has less than a third of its period left
  then. The check looks the tokens up at the key service while the store is open, so a token that was
  revoked fails it at once; while the store is sealed it names the last end date it saw, as such. It fails
  when a token ends in less than `CONNECT_KEYSERVICE_TOKEN_WARN_DAYS` (default 7).
- **The recovery token** (periodic, period 1 year, policy `connect-recovery`) lies in
  `infra/connect/keyservice/recovery.token`, mode 0600. It is a convenience: it lets `bootstrap` start
  the generation of a root token while the listener keeps the unauthenticated endpoints closed, and
  finishing takes a quorum of the shares. It is not the only way; see the emergency path below.
- **Rotating the registry's token**, or replacing it after the registry stood still for longer than
  the period (the token is then gone): `papaia-ctl connect-keys bootstrap --token-only`. Press Enter
  at the token prompt and give three shares: a root token is generated, a new token is written, the old
  one is revoked, the root token is revoked again, and the registry is restarted to read the new file.
- **Replacing the recovery token** after a backup or a copy of the configuration directory was lost:
  `papaia-ctl connect-keys bootstrap --rotate-recovery` (Enter at the prompt, three shares). It revokes the old
  token whether or not it is still valid, issues a new one, and writes an audit row (`connect_keys_token_issued`,
  `rotated: true`). A stolen recovery token alone opens nothing, but replace it all the same. If the old
  token cannot be revoked, the command says it was **not** replaced cleanly: the new token is in place and
  stays, the old one may still be valid, the audit row says `connect_keys_token_revoke_failed`, the exit
  status is 3, and the message names the accessor to revoke with a root token. The same holds for the
  registry's token.

## Lost shares, a lost token, a new root token

- **Lost shares.** Any three of the five open the store. A holder who lost his share is no loss while
  three others keep theirs, but the store cannot issue a share again: init shows them once, and
  re-keying needs a quorum and is not part of `papaia-ctl`. With fewer than three shares left **the
  keys are lost, and with them every credential the registry stores**: the database cannot be
  opened, the accounts must be entered again. Count the holders once a year, and have every holder
  show that he still has his share (the first characters), never the share itself.
- **A new root token.** `connect-keys bootstrap` with Enter at the token prompt makes one from the
  recovery token and three shares and revokes it at its end. The recovery token is in the
  configuration directory, which a backup holds (see below).
- **Neither the recovery token nor the initial root token: the emergency path.** OpenBao 2.7 keeps the
  unauthenticated endpoints for the generation of a root token closed
  (`disable_unauthed_generate_root_endpoints`, default `true` in the listener). Set to `false` for a
  short time, the shares alone suffice. Tried against the pinned image 2.7.4: **a reload is not enough,
  a restart is.** `SIGHUP` reloads the audit device and the certificates but the endpoint stays closed
  (`unsupported operation`); after a restart of the container it answers. Steps:
  1. In a copy of the release, add `disable_unauthed_generate_root_endpoints = false` to the `listener`
     block of `src/infra/connect/keyservice/config/openbao.hcl`, and `docker restart` the container
     `connect-keyservice`. The store is sealed again.
  2. `papaia-ctl connect-keys unseal` with three shares.
  3. In the container, with the three holders present: `echo '{}' | docker exec -i <container> bao write
     -format=json sys/generate-root/attempt -` (it returns the one-time pad `otp` and a `nonce`), then
     for each of three shares `docker exec -i <container> bao write -format=json sys/generate-root/update -`
     with `{"key": "<share>", "nonce": "<nonce>"}` on standard input. The last answer holds
     `encoded_token`; the root token is its base64 decoding XOR the pad. Do the XOR on a host you trust, and
     do not put a share, the pad or the token on a command line.
  4. Use the root token (`bootstrap --rotate-recovery` at its prompt issues a new recovery token), revoke it,
     **close the path**: set the listener setting back to `true` (or remove it), `docker restart` the
     container, unseal, and run `papaia-ctl doctor key_service`. The check **fails while the listener
     allows the unauthenticated generation** (the configuration file says so, or the running service
     answers on the endpoint) and names this step.
     A limit: the running service is asked only while it is unsealed, so a sealed service that was not
     restarted after the setting was closed shows a still-open endpoint only after the unseal; the restart is
     part of closing the path.
  The live test runs this path against the pinned image. Where the release is a read-only checkout you cannot
  edit, this path needs an own copy of `src/infra/connect/keyservice/config/`.
- With fewer than three shares none of this helps: see "Lost shares".

## Rotating the master key

`papaia-ctl secrets rotate connect/credentials` runs the registry's `rotate-keys`. With the key
service the new key version is made in the store first, and the old one is switched off there after
the registry has sealed every credential again. `papaia-ctl` does not do the two steps in the
store; they take a root token (let `connect-keys bootstrap` generate one, or use the initial one
while you still have it) in the container of the key service:

```sh
docker exec -i -e BAO_TOKEN <keyservice container> bao write -f transit/keys/papaia-connect/rotate
papaia-ctl secrets rotate connect/credentials
docker exec -i -e BAO_TOKEN <keyservice container> bao write transit/keys/papaia-connect/config min_decryption_version=2
```

(`-e BAO_TOKEN` takes the value from your shell's environment; do not type the token into the command.)
The key of the journal is not rotated: that would break the check of the earlier entries.

## Backup and restore

`papaia-ctl backup` archives the volume `connect-keyservice` (the store) with the database and the
key volume in the module `connect`, and the configuration directory with the recovery token. It
leaves out the volume `connect-keyservice-token`: a restored token is expired or revoked.
**The shares are not in a backup, and a restore needs them.** The store in the backup is sealed.

To restore (`papaia-ctl restore --only=module:connect`, or the whole point):

1. `papaia-ctl start`: the key service comes up sealed with the restored store.
2. `papaia-ctl connect-keys unseal`, with three shares of the installation that was saved.
3. `papaia-ctl connect-keys bootstrap --token-only`, Enter at the token prompt and three shares. The
   registry's token volume is new and empty; the command issues a token for it.
   The command restarts the registry, which reads the new token at its start.

Restore to a restore point whose recovery token is still valid (it lives a year from its last
renewal, and the check `core/key-service` keeps it renewed); with an older one use the emergency path. Test the procedure once on a spare host before
you depend on it: a backup without its shares is no backup of the credentials.

## Why the store is unsealed by hand

OpenBao can unseal itself with a static key that needs no cloud service. The key is a file. On the
same disk as the store, or in the same backup, it protects against nothing that matters: whoever has
the disk or the backup has the key too, which is the case the key service is there for. A key on
separate media (a token that is plugged in at the start) or in a TPM does protect against a stolen
disk. The core cannot tell where a file lives, so it does not offer the switch. An operator with such
a medium can change the configuration file (`src/infra/connect/keyservice/config/openbao.hcl`) in his
own copy of the release; the shares, `init` and the recovery are then different, and this guide does
not cover them.

## Switching it off

`setup --no-connect-key-service` is refused while the volume `connect-keyservice` exists: the registry
would fall back to key files and could not open what the store's key sealed. The same holds for
`setup --no-connect`. `papaia-ctl stop` stops the service and keeps its store. To remove the
key service for good, remove its data with the registry's:
`papaia-ctl uninstall --clean-up` deletes the volumes of the installation, the store and the
credentials with them.

## Commands and settings

| Command | Does |
| --- | --- |
| `papaia-ctl connect-keys init [--shares=5] [--threshold=3]` | Initialises an empty store, prints the shares and the initial root token once. Exit 3 without a terminal or on an initialised store. |
| `papaia-ctl connect-keys unseal` | Reads shares without echo until the store is open. Exit 0 open, 1 still sealed, 3 error. |
| `papaia-ctl connect-keys status` | One line. Exit 0 unsealed (or the profile is off), 1 sealed or not initialised, 2 not running or not answering. |
| `papaia-ctl connect-keys bootstrap [--token-only] [--keep-root]` | Makes the store ready; with `--token-only` only a new registry token. Exit 3 on error. |
| `papaia-ctl connect-keys renew [--force]` | Renews the tokens that have a third of their period left (all with `--force`). |
| `papaia-ctl doctor key_service` | Warn while sealed, fail after the limit, fail when a token ends soon. |

Every command that changes something writes a row to the host's audit journal (operation
`connect-keys`, events `connect_keys_init`, `connect_keys_unsealed`, `connect_keys_bootstrap`,
`connect_keys_token_issued`, `connect_keys_token_renewed`) with counts and names, never a share,
a token or a key.

Settings that you add by hand to `infra/connect/.env` (they are not in its template), read by `papaia-ctl` only:

| Variable | Meaning |
| --- | --- |
| `CONNECT_KEYSERVICE_SEALED_MINUTES` | Minutes the store may stay sealed before the check fails, 1 to 10080, default 15 |
| `CONNECT_KEYSERVICE_TOKEN_WARN_DAYS` | Days before the end of a token at which the check fails, 1 to 30, default 7 |

The host needs swap that is off or encrypted: the service runs without mlock, so the memory that holds
the unsealed keys is not locked against being written to disk. `doctor key_service` reads `/proc/swaps`:
no swap or only dm-crypt devices pass; a plain swap partition warns; a swap file, or a host that does not
show its swap (macOS, Windows), warns with this requirement, because encryption cannot be seen there. The audit log of the service goes to
the container's log (`papaia-ctl logs connect-keyservice`), without raw values.

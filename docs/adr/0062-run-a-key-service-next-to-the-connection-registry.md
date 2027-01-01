---
adr: 0062
title: Run a key service next to the connection registry
status: Proposed
date: 2027-01-01
deciders: []
tags:
  - architecture
  - security
  - connect
supersedes: null
superseded_by: null
---

# 0062. Run a key service next to the connection registry

## Context

The connection registry ([ADR 0021](0021-connection-registry-as-a-core-profile.md)) seals every
stored credential with a data key of its own and wraps that key with a master key. Its key
provider `file` keeps the master key, and the key of the journal's marks, as files in the volume
`connect-keys`, next to the database it protects and in the same backup. A copy of the host's
disk or of the backup then holds the credentials and the key that opens them. The registry
has two providers that keep the keys elsewhere: a hardware module, and the Transit engine of an
OpenBao server. The core supports neither: an operator who wants `openbao` runs the server
himself, and the core treats the provider as one that holds the key outside the host, so it
leaves the registry's route out of the host open ([egress.md](../egress.md#the-connection-registry)).
A registry that signs with a key of its own (a target that asks for a signed assertion)
cannot do it with the provider `file` at all.

What an operator of one host needs is a key service that starts with the stack, that only the
registry reaches, and that keeps the key out of the disk and the backup that hold the data.

Constraints:

- The pinned registry image reads `CONNECT_KEY_PROVIDER`, `CONNECT_OPENBAO_URL` and
  `CONNECT_OPENBAO_TOKEN_FILE` (`service-env.json`). `connect_env.check` refuses a variable the
  image does not read, so the profile may set no other.
- The registry does not ask the key service when it starts. While the store is sealed every
  operation on a credential fails with a key error, and it works again after the unseal.
- The pinned image reads its token file once, when it starts, and stops when the file is missing;
  it never renews the token. A release of the registry that signs with a key of its own renews the
  token of its signing key itself, for the time the registry runs, and no other.
- The registry cannot change its key provider over stored data: it stops with "keys missing".

## Decision

**An optional core profile `connect-keyservice` runs OpenBao beside the registry, for a new
installation.** `papaia-ctl setup --connect --connect-key-service` switches it on; it needs
the profile `connect`; the identity provider may be the bundled one or an external one.

The service:

- `openbao/openbao` 2.7.4, pinned by digest, a single node with integrated (Raft) storage in the
  volume `connect-keyservice`. OpenBao is MPL-2.0; it runs unmodified as a network service, as
  the other copyleft images of the core do ([THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md)).
  It has no file storage any more, so Raft is the storage of a single node too.
- TLS 1.3 with a certificate of the platform PKI for `connect-keyservice`, on the internal
  network `papaia-connect-keys-net` that holds the registry and the key service and nothing else.
  No port is published and no add-on may attach it. The registry joins the network, mounts the
  volume with its token and gets one CA file through a generated override (what it trusts already for
  its identity provider, the local CA or, with an external provider, the public roots of its image and the
  company roots, plus the platform CA; the registry has one variable for all of it).
  That file applies to every outbound call of the registry, because the variable replaces its roots: with an
  external provider it is the image's system roots, the company roots and the platform CA, where the
  registry used the root set of its HTTP library before (close to, not guaranteed equal to, the image's
  file). The platform CA is acceptable in it because its key lies on the same host. The image's roots are
  read once by a container that never pulls and are written only if every block is an X.509 CA certificate
  (at most 1 MiB and 400 blocks). The registry's own part of the compose file is the same with and
  without the profile.
- A read-only root file system, the image's own user, all capabilities dropped and
  `no-new-privileges`. mlock is off (`disable_mlock`), so no capability is needed for it; the
  host's swap must be off or encrypted.
- The health check counts a store that answers as healthy, sealed or not, and writes `sealed` or
  `unreachable` into its log. The store is sealed after every restart, so a sealed store that made
  `start` wait or fail would make every restart of the host one.
- The declarative audit device writes to standard output, without `log_raw`.

The keys. The registry's provider asks for one Transit key of type `aes256-gcm96`, derived, not
exportable (`papaia-connect`; the account is the context), and one of type `hmac`, 48 bytes, for the
journal (`papaia-connect-journal`). A policy gives the registry's token `encrypt`, `decrypt`, `hmac`
and `verify` on those two, and `renew-self` and `lookup-self`; nothing else.

**The seal is Shamir's, and the store is unsealed by hand.** `init` makes 5 shares with a threshold
of 3 (`--shares`, `--threshold`), prints them once to the terminal and refuses anything else. `unseal`
reads them without echo. The operators who hold them are the only ones who can open the store.

**The operator commands are `papaia-ctl connect-keys init|unseal|status|bootstrap|renew`.** They run
`bao` in the service's container, because nothing else reaches the address. A share goes in on standard
input, a token through the environment of the `docker exec` process, never on a command line. Every
state change writes a row to the host's audit journal, with counts and names and no value.

- `bootstrap` takes a root or admin token from the terminal, or with none asks for a quorum of the
  shares and generates a root token. It enables Transit, writes the policies, makes the two keys (and
  refuses an existing key of another type or one that can be exported), issues the registry's token as
  an orphan, periodic token into a volume only the registry's user reads (a throw-away container of the
  service's image writes it, mode 0400), restarts the registry so that it reads that file, and revokes a
  root token it used. `start` puts a placeholder into the file before the registry's first start, so
  that the registry runs, and refuses every operation on a credential, until the bootstrap. It checks before every step,
  so a repeated run changes nothing that is in place.
- OpenBao 2.7 keeps the unauthenticated endpoints for a root token generation closed
  (`disable_unauthed_generate_root_endpoints`), so the operators' normal way needs an authenticated
  caller. `bootstrap` therefore makes a **recovery token** whose policy allows that generation and
  nothing else, and keeps it in a file only the owner of the configuration directory reads. It is a
  convenience that keeps the listener closed: finishing the generation takes a quorum of the shares, so the
  token alone opens nothing, and without it the shares alone still suffice through the listener
  setting (the emergency path of the guide; tried against 2.7.4: a reload is not enough, a restart is).
  `bootstrap --rotate-recovery` replaces it after a lost backup.
- OpenBao caps the period of a token at the maximum lease of its token store, 32 days; `bootstrap`
  raises that to a year. The registry's token has a period of 30 days, the recovery token, which
  has to outlive a restore point, of one year. The pinned registry does not renew its token, so the
  core does: `connect-keys renew`, and the check `core/key-service` every five minutes, renew a
  token when a third of its period is left. A host that stood still for longer than the period needs
  a new registry token: `connect-keys bootstrap --token-only`.

**The profile is for a fresh installation and refuses otherwise.** Setup reads the Docker volumes of
the project: the registry creates `connect-db` and `connect-keys` on its first start, so either one
says it has run with the provider `file` and may hold credentials sealed with key files. The core
cannot look into the database, and a volume of an earlier registry without credentials is refused as
well; the message names the volumes and how to remove them. A store of this profile that exists
(`connect-keyservice`) is no such case, so a repeated setup passes. Switching the profile off, or the
registry off under it, is refused while the store exists: the registry would fall back to key files
and could not open what the store's key sealed.

**The registry's route out.** The provider `openbao` stood for a key held outside the host and left
the route open. With the profile the key service is on this host on a network without a route, so the
registry's network is closed under the same conditions as for `file` ([ADR 0055](0055-make-the-connection-registry-a-source-of-the-egress-proxy.md)), and the
registry reaches `connect-keyservice` directly (`NO_PROXY`). An `openbao` the operator runs elsewhere
leaves the route open as before.

**Backup.** The store's volume is part of the core's backup and restore (module `connect`); the shares
are not, so a restore needs them: a backup of the store opens nothing without them. The token's volume
is left out, like the other key volumes: a restored token is expired or revoked.

**Auto-unseal is not offered.** OpenBao has a static-key seal that needs no cloud service. Its key is
a file; a file on the host's disk protects against nothing that matters, because the disk and the
backup that hold the store would hold the key that opens it, and root on the host reads it. The key
service's one purpose is that this is not so. A key on separate media or a TPM protects against a
stolen disk, but the core cannot tell where a file lives or whether a module seals it, so it could only
offer a switch whose safety it cannot check. An operator who has such a medium can configure the seal
in a copy of the configuration file; the shares and the recovery procedure then change, and this
decision does not cover that case.

## Consequences

- **Positive**: The master key and the journal key are not in the volume of the registry, in its
  backup or on the disk in clear; a copy of the disk or of a backup holds credentials and a store that
  is sealed, and no share. The registry can run a provider that holds keys for a target that signs.
  The service is off by default, and with it off the compose file, the generated files and the golden
  snapshot are unchanged.
- **Negative**: The store is sealed after every restart of the host or the container; until operators
  with three shares unseal it, the registry cannot open a credential. The service is one node: its
  outage is the registry's outage. Lost shares beyond the threshold are lost keys, and with them every
  stored credential. Root on the running host is not stopped: it can read the memory of the unsealed
  store, the token file and the recovery token.
  One root without basic constraints in a later registry image makes the whole root file be refused,
  and the check reports it. After the emergency path the check sees an endpoint that is still open on a
  sealed, not restarted service only after the unseal, so the restart belongs to closing it.
- **Neutral**: The registry's token is a periodic token that the core renews; a host that stands still
  for more than 30 days needs `bootstrap --token-only`. A later registry release needs one more
  variable for its signing token, one more policy and a key per
  application; the profile mounts the folder for it already.

## Alternatives considered

- **Leave the provider `openbao` to the operator, with an address.** It works today, and the operator
  runs, secures, renews and backs up the server. Rejected: the point is a default that is safe.
- **File storage instead of Raft.** The image of this version has none.
- **A hardware module.** The registry supports it; a single host rarely has one. Its provider is
  unchanged.
- **Auto-unseal with a static key on the same host.** See above: it protects against nothing.
- **Unseal at start from a file of the shares.** The same as the static key, with extra steps.
- **Let `start` wait for the unseal.** A restart of the host would not come back until a person
  is at a terminal; the registry runs without the key service and recovers when it is unsealed.
- **Make the registry renew its own token.** Not ours: it is a change of the registry, and the core
  has the check it needs. A registry that does so makes the renewal in `core/key-service` a second
  renewal, which does no harm.

## References

- [docs/connect-keys.md](../connect-keys.md): the operator guide.
- [ADR 0021](0021-connection-registry-as-a-core-profile.md), [ADR 0055](0055-make-the-connection-registry-a-source-of-the-egress-proxy.md).
- OpenBao documentation: Transit secrets engine, Shamir seal, static key seal, `generate-root`,
  declarative audit devices.

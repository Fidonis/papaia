# Platform PKI and trust bundle

Every installation has one certificate authority for TLS between its own services, the
**platform CA**. Modules and core services get their certificates from it, in one layout
(contract `papaia.platform-pki/1`), and trust one bundle. Company root certificates are
added to that bundle in one place. The decision behind it is
[ADR 0019](adr/0019-issue-internal-tls-from-one-platform-ca.md); what the security profile
asks of it is [ADR 0022](adr/0022-one-security-profile-for-the-whole-installation.md).

- [When TLS between containers is required](#when-tls-between-containers-is-required)
- [TLS to the module services](#tls-to-the-module-services)
- [Asking for certificates](#asking-for-certificates)
- [What a service gets](#what-a-service-gets)
- [The CA key](#the-ca-key)
- [Lifetimes and renewal](#lifetimes-and-renewal)
- [A new CA](#a-new-ca)
- [Company CA certificates](#company-ca-certificates)
- [Checking the certificates](#checking-the-certificates)
- [Commands and files](#commands-and-files)

## When TLS between containers is required

The security profile `PAPAIA_SECURITY_PROFILE` decides
([configuration.md](configuration.md#what-each-security-profile-means)):

- `standard`: TLS ends at the reverse proxy. The audit ingest (`papaia-audit:8443`) uses
  mutual TLS with its own CA (see below). The platform certificates are issued for every
  request.
- `kritis`: the same, and an add-on must request certificates: an add-on without a `pki:`
  request is refused by `papaia-ctl addon install`, and `papaia-ctl start` stops before
  anything starts while such an add-on is active. The core reaches the module services
  over TLS ([below](#tls-to-the-module-services)). Whether another add-on uses its
  certificates on its own links is up to the add-on.

Apart from the module services, the links between core containers do not use TLS yet in
either profile. papaia-lifecycle
gets its certificates (`src/infra/lifecycle/pki.yaml`), but its compose file does not
mount them and its calls do not present a client certificate; wiring the core links to
the platform PKI is a later step.

The certificates are issued in both profiles; the edge CA of the reverse proxy (below,
[ADR 0035](adr/0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md)),
the Keycloak CA (`<config>/certs/local-ca.crt`) and the link CA of distributed
installations stay as they are. So does the ingest CA of the audit store
([audit.md](audit.md)): mutual TLS at `papaia-audit:8443` accepts only client certificates
of that CA whose fingerprint is listed for their source (`papaia-ctl audit cert <source>`),
so a certificate of the platform PKI is not an audit source.

## TLS to the module services

Under `kritis` the core points at Flow (`papaia-flow`), the assistant (`papaia-assist`),
Me (`me-web`), the workplace (`work-web`, `papaia-work-bff`) and the connection registry
(`connect`) only over TLS of the platform CA (`tools/lib/module_tls.py`):

- **Proxy.** The proxy host of each of their interfaces (`integration.nginx`,
  `ME_PUBLIC_URL` for `me-web` and `WORK_PUBLIC_URL` for `work-web`) forwards with https. The proxy checks the certificate
  against the platform CA under the service's name (`proxy_ssl_verify on`,
  `proxy_ssl_name`), speaks TLS 1.3 and presents its own client certificate
  (`src/infra/nginx/pki.yaml`). `papaia-ctl npm-provision` corrects a host that still
  forwards in plain HTTP. `papaia-ctl proxy list` marks these forwards `tls-platform-ca`.
  The host of the main address, which redirects every request to Mein Bereich, names
  `me-web` with the same https upstream.
- **Sign-out.** Keycloak does not trust the platform CA, so it no longer calls the
  back-channel logout of Me and the workplace on the stack network (`http://me-web:8000`,
  `http://papaia-work-bff:8000`). The realm sync sets it to `ME_PUBLIC_URL` and
  `WORK_PUBLIC_URL` + `/auth/backchannel-logout`, through the proxy, as for the add-ons
  (`tools/lib/sign_in.py`; with a local `.localhost` name the call fails and the module
  learns of the sign-out at the next token refresh).
- **Catalog.** Their addresses in `platform/services.json` are https, under a name their
  server certificate covers (the service, its container name or a network alias of the
  service, in that order). Me calls the assistant and the workplace's module API
  (`work.me`, `https://papaia-work-bff:8000/api/me/settings`) at that address and checks
  it against the platform CA.
- **me-web.** The override `overrides/docker-compose.module-tls.override.yml` mounts
  `<config>/pki/core/me-web/` into `me-web`, which then listens with its server
  certificate (`src/infra/me/pki.yaml`) and checks the modules it calls against the
  platform CA. The same override mounts `<config>/pki/core/nginx-proxy-manager/` into the
  proxy. Under `standard` the override is removed. After a switch back from `kritis` the
  stored hosts of the proxy still name files of that folder, and the proxy does not start
  without them: the next `start` mounts the folder into the proxy once more, `npm-provision`
  rewrites the hosts, and the same `start` recreates the proxy without it. A host made by hand
  that names a file there is left as it is, and the folder stays mounted as long as it does.
- **The workplace.** The same override mounts `<config>/pki/core/papaia-work-bff/` and
  `<config>/pki/core/work-web/` (`src/infra/work/pki.yaml`) and sets `WORK_TLS_CERT_FILE`
  and `WORK_TLS_KEY_FILE` in both: they then serve https only, on their ports 8000 and
  8080. `work-web` forwards to `https://papaia-work-bff:8000` and checks the certificate
  against the platform CA (`WORK_BFF_CA_FILE`) and the name. This needs the images of
  papaia-work 0.2.0 or later. Under `standard` `npm-provision` keeps the workplace's proxy
  host as it is and only takes back an https upstream that `kritis` left.

A module service without a server certificate for the name it is reached under stops the
render: `papaia-ctl proxy list`, `npm-provision`, `catalog render` and every `setup`,
`start` and `addon` step name the service and refuse the plain upstream. It is never
forwarded in plain text. The module must then add the name to `server.dns` of its `pki:`
request. Other add-ons keep plain HTTP behind the proxy under both profiles.

## Asking for certificates

An add-on asks in its manifest, `papaia-app.yaml` (contract generation 11, so it lists
`11` in `requires.addon_api`):

```yaml
pki:
  services:
    - name: studio-gateway        # a DNS label; the CN of the client certificate
      uid: 10001                  # numeric user of the container that reads the files
      server:
        dns: [studio-gateway]     # names the service is reached under
      client: true                # also a client certificate
    - name: studio-db
      uid: 999
      server:
        dns: [studio-db]
    - name: studio-worker
      uid: 10001
      client: true                # client only
```

Each entry needs a server certificate, a client certificate or both. Unknown keys, a
name that is not a DNS label, a server name that is not a DNS name (no wildcards) and a
name requested twice are refused. `uid` may be left out: the files then belong to the
user that runs `papaia-ctl`.

A core service asks in a `pki.yaml` next to its compose file, with the profile it
belongs to; its files land under the module name `core`. An add-on cannot be named `ca`,
`core` or `edge`: those directories of `<config>/pki/` belong to the platform CA, the core
and the edge CA.

```yaml
profile: lifecycle
pki:
  services:
    - name: papaia-lifecycle
      server: {dns: [papaia-lifecycle]}
      client: true
```

The release ships one: `src/infra/lifecycle/pki.yaml`.

In a core request, `client` may also depend on further profiles: a client certificate is
issued only while every profile named in `with_profiles` is on as well, and removed when one
of them goes. `src/infra/me/pki.yaml` uses it for `me-web`, which calls the connection
registry with mutual TLS only while the profile `connect` is on too, and
`src/manager/pki.yaml` for `papaia-manager`, which gets a client certificate only:

```yaml
profile: me
pki:
  services:
    - name: me-web
      uid: 10001
      server: {dns: [me-web]}
      client:
        with_profiles: [connect]
```

An add-on's `client` is `true` or `false` only.

An add-on requests certificates for the services of its own compose file: the `name` of each
entry is a service there. Neither that name nor a `server.dns` name is one that the core
or another installed add-on holds: a name of the core's PKI requests, of its compose files or
its catalogue, a name another add-on asks for, or a service of another add-on's compose
file. Nor is it a host name of the installation, the host that `PAPAIA_HOST`, `AUTH_HOST`,
`NPM_ADMIN_HOST`, `DOMAIN_SERVER`, `LITELLM_PUBLIC_URL`, `AGENTGATEWAY_PUBLIC_URL`,
`LOCALAI_PUBLIC_URL`, `MANAGER_PUBLIC_URL`, `QDRANT_PUBLIC_URL`, `ME_PUBLIC_URL` or
`WORK_PUBLIC_URL` of the root `.env` names: what answers there belongs to the platform. A
`server.dns` name is also its own: the name of a service of its compose file, a name one of
its services declares for itself in its compose file (an alias on one of its networks, a
`container_name` or a `hostname`, `${VAR:-default}` read as the default, read as Compose reads the file) or its own
name, and nothing else. A prefix such as `<add-on>-` is no claim: `foo` cannot take `foo-bar-api`
unless its compose file gives a service that name, so an add-on `foo-bar` is not refused its own
later. A declared alias is held like a service name: the later of two add-ons that declare it
gives way, and an alias that is a name of the core (`model-gateway`, `keycloak`, `prefs`,
`papaia-audit`, which a relay service may declare to reach the core) stays refused as a name
for a certificate. Every such name, and the `name` of each entry (the `CN`),
is one plain label: no dot, so no public suffix, no host below a public domain and no IP
literal; no wildcard; no upper case and no trailing dot; no number, decimal or hexadecimal (a
resolver reads `127` or `0x7f000001` as an address); no IDNA or punycode label (`xn--`, or `--`
in the third and fourth place). `localhost` and the
other names every host has for itself are not an add-on's either, and neither is any name the
core's compose files give a service: its service name, `container_name`, `hostname` and the
aliases on its networks (the model gateway's `model-gateway`, for one). The
core's services trust the platform CA next to the public roots for calls to the outside, and the
CA has no name constraints, so a certificate of it for `login.example.com` would let a service
that answers to that name on a shared network stand in for the real one. A certificate of the platform CA proves the name of a service, and a client certificate carries
`CN=<service>`, by which the peer authorizes it: an add-on must not hold one for the name of a
core service or of another module. (Requests of the core's own `pki.yaml` files are not bound by
this: they ship with the release.)

Of an add-on's compose file, `docker-compose.yml`, the services are read as the core reads
the compose files of add-ons everywhere (`!override` is read as its value; a key under `!reset` is not there, as
Compose reads it, so a service `evil: !reset {}` is no service of the add-on), with the files its `include:` names. Only regular files inside the add-on's
folder are followed (symbolic links are resolved first, then the place of the file is checked),
at most 64 files of 1 MiB each and 8 levels deep; a file met twice is read once. `addon install`
and `addon upgrade` refuse an add-on that asks for certificates when the services cannot be
determined: a file that does not parse or cannot be read, an `include:` that is not a list
or names a missing
file, a remote one, a path with a variable, a file outside the folder, a FIFO or a device, or a
file that is too large or too deep. At `start` the certificates the add-on has then stay as they
are, with a warning.

`addon install` and `addon upgrade` apply the same rule, before anything is changed: the
block is judged against the compose file of the version, the names taken, and the others'
requests. An add-on installed or upgraded gives way to the others: it is also refused when a
service of its compose file has the name of a request of the core or of another installed
add-on for a *server* certificate, or answers to the name of such a request of another add-on
under an alias, a `container_name` or a `hostname`, and the refusal says which. Such another
name that is one of the core's is no conflict here, as a relay declares it to reach the core.
A service named like a request for a client certificate alone is no conflict either: the core's
own `qdrant-ingest` asks for a client
certificate, and the catalog add-on of that name, which asks for none, is installed next to
it. What such an add-on may hold is still its own names only: it cannot ask for a certificate
under the name of that service, because its `CN` would be the core's.

Only an installed add-on holds names: an active one (`addon remove` keeps the entry, inactive).
In the runs that issue certificates (`start`, `addon start`, `pki renew`), of two add-ons with a
name in common the one that already has a certificate of the platform CA issued for it keeps
the name, whatever the order of `deployment.yaml` says, which an edit or a restore can change;
only where both or neither have one the earlier add-on keeps it, the order being that of their
first installation (an add-on installed again keeps its place). The later one gives way; the
holder is not affected and keeps its certificates. `addon install`, `addon upgrade` and `addon
rollback` do not weigh who came first: the add-on they act on gives way to every other installed
add-on. An add-on that holds certificates can therefore be refused an upgrade or a rollback over
a name an add-on installed after it declares; its certificates are not touched by that.

Two limits are known. A certificate that has expired still counts as issued when two add-ons
claim a name, so its add-on keeps the name until the request is dropped or `papaia-ctl pki
purge` removes it. And a file of the operator at a path the core generates (an override named
like a generated one) is overwritten by the next render, as it always was.

`addon rollback` applies the rule of the install to the version it goes back to, before anything
changes: a version the install would refuse over a name is refused, with the holder named.
The way back of an upgrade that failed (`--automatic`) is not refused, as it must not leave the
add-on half upgraded: it goes back, a warning names the holder, and the next run that issues
certificates holds back the add-on's request for that name while the other keeps it.

A name can still come in afterwards, for example with an update of the core or a changed
setting of the installation. Whatever is
then wrong with one add-on's request stays with that add-on: the run that issues
certificates (`start`, `addon start`, `pki renew`) leaves out that add-on alone, a warning
names each of its requests (`<add-on>/<service>: not issued: ...`, with who holds the name),
and the core's own requests and every other add-on's go on. This covers a name the core or an
earlier add-on holds, a host name of the installation, a service the compose file lacks, a
block that is malformed and a manifest that cannot be read or is no mapping. What the PKI wrote
for that add-on earlier is not left in
use: its `tls` and `client` keys and certificates are renamed in their directory to
`tls.key.held`, `tls.crt.held` and the like, which no service reads, with owner and mode as
they were; the CA's files are never touched and a later run does the same again without
effect. A manifest that cannot be read or is no mapping, or a compose file whose services
cannot be determined (a file edited after the install), sets nothing aside: the certificates the
add-on has stay as they are and are not renewed, and the warning says so; the names they were
issued for stay that add-on's meanwhile (the inventory marks such a request `keep`). The
inventory lists the request with the state `held` and the reason, `papaia-ctl pki status` names it as needing
a look, and `doctor certs` shows the certificate set aside, with the days it is still valid,
as a warning. A running service keeps the key it has already loaded until it restarts. As
after a renewal, a service reads its files again when it watches `generation` or at its next
start, and the run restarts nothing of an add-on (only a running `me-web` whose copy of a
module CA changed); restart the service of the add-on to end its use at once. Once the
request is in order again, the next run issues fresh files and removes the `.held` ones;
`papaia-ctl pki purge` takes every certificate of the installation. Under the `kritis`
security profile two faults still stop the run with an error: an add-on without any request,
and a request for a name the core itself holds (a host name of the installation holds that
add-on back only). Under `PAPAIA_PKI_MODE=external` the
operator's certificates are not moved.

## What a service gets

```
$PAPAIA_PKI_DIR = <config>/pki/
  ca/                          0700  the CA, read by papaia-ctl only
  ca-bundle.crt                0644  every CA the services trust
  inventory.json               0644  what is issued, with end dates
  <module>/<service>/          0700  owned by the service's uid (0711 once root handed it
                                     to another account than the operator's)
    ca.crt                     0644  the bundle
    tls.crt, tls.key           0644 / 0600  server certificate (when `server` is requested)
    client.crt, client.key     0644 / 0600  client certificate (when `client: true`)
    generation                       raised whenever something here changed
    request.json                     what was requested
```

- Server certificates carry `extendedKeyUsage serverAuth` and the requested names; client
  certificates carry `clientAuth` and `CN=<service name>`. The peer authorizes by that name.
- Keys are ECDSA P-256. A key is replaced before its certificate and `generation` is
  written last: a service that sees a new `generation` sees a complete set.
- A compose file mounts only its own directory, read-only, for example
  `${PAPAIA_PKI_DIR}/studio/studio-gateway:/run/secrets/tls:ro`. Ownership is handed to
  `uid` when `papaia-ctl` runs as root; otherwise `papaia-ctl` warns on Linux when the
  service runs as another user.

## Handing the files to the services

Only root can give a file to another user. On Linux, when the operator is not root and a
service runs as a user of its own, `start` stops before it starts anything and names the
command:

```bash
sudo tools/papaia-ctl pki renew
```

Run as root, `pki renew` hands the existing files of every service to its `uid`, also when
no certificate is due, and the client folders of the audit sources as `start` as root does
([audit.md](audit.md)). Files it creates otherwise go to the owner of the configuration
directory. A handed-over directory is `0711`: the service opens its files, and the
operator's later runs read the public ones (certificates, `request.json`, `generation`)
but write nothing there. A certificate that becomes due in it is reported with the same
command and stays in place; a missing one stops the run. A new CA (`pki rotate-ca`) and
`pki purge` need root as well. The file sharing of Docker Desktop on macOS and on Linux
does not enforce the owner, so nothing is refused there; inside WSL 2 the owner counts.

## The CA key

The key of the platform CA is `<config>/pki/ca/ca.key`, mode 0600 in a 0700 directory,
owned by the user that runs `papaia-ctl`. No container mounts it, and the service
directories never contain it. It is part of the configuration backup like the Keycloak CA.
Whoever can read the configuration directory as that user or as root can sign
certificates; papaia-manager runs `papaia-ctl` and can, which is the same boundary as for
the other keys there.

## Lifetimes and renewal

| Certificate | Lifetime | Renewed |
|---|---|---|
| Platform CA | 10 years | a new CA is staged a year before its end and becomes the active one 30 days later; at once with `pki rotate-ca` |
| Server and client certificates | 90 days | once two thirds of their lifetime have passed (30 days left), at once when the request or the CA changed |

A leaf never outlives its CA: in the CA's last 90 days new leaves end with it, and once less
than a day is left papaia-ctl refuses to issue until a new CA is active.

`papaia-ctl setup`, `papaia-ctl start`, `papaia-ctl addon start` and, for the version
they switch to, `addon upgrade` and `addon rollback` issue what is missing, renew what is
due and remove the directory of a service that is no longer requested. A run with nothing
to do changes nothing. Every issue, renewal, removal, new CA and import is one
`papaia.audit/1` row in the audit outbox
(`<config>/audit/outbox/papaia-ctl.jsonl`) with one correlation id per run; no key or
certificate content is written there.

On a host that is not restarted for weeks, nothing renews unless something runs:

```bash
papaia-ctl pki renew            # what is due
papaia-ctl pki renew --force    # every certificate again, same CA
```

Run `pki renew` once a day, for example from cron, with the paths of your checkout and
configuration directory:

```
15 3 * * *  /opt/papaia/tools/papaia-ctl pki renew --config-dir=/opt/papaia-config
```

or from a systemd timer:

```ini
# /etc/systemd/system/papaia-pki-renew.service
[Service]
Type=oneshot
ExecStart=/opt/papaia/tools/papaia-ctl pki renew --config-dir=/opt/papaia-config

# /etc/systemd/system/papaia-pki-renew.timer
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Run it as the account that runs papaia-ctl otherwise (the owner of the configuration
directory, in the `docker` group), or as root when the services run under other users
(papaia-ctl then hands each service's files to its user). A running service reads the new
files when it watches `generation`, otherwise at its next start: restart such services
within the 30 days between the renewal and the end of their old certificate. Mein Bereich
trusts an add-on's endpoint by a copy of its `ca.crt` (`personal-settings/module-ca/`), which
every run of the PKI writes again; on one host, the run restarts a running `me-web` whose
copy changed.

## A new CA

```bash
papaia-ctl pki rotate-ca
```

takes one of two steps:

1. **Staged.** A new CA is made next to the active one and **added to every bundle**
   (`ca.crt` of every service, `ca-bundle.crt`, the trust bundle). Certificates do not
   change; every service trusts both CAs once it has loaded its new `ca.crt`.
2. **Active.** Run again, or on its own once the staged CA has been in the bundles for 30
   days, the staged CA becomes the active one and **every certificate is issued again**
   by it. The old CA stays in the bundles, as `retired`, until its last certificate has
   ended (the leaf lifetime); a later run removes it.

Between the two steps, restart the services that do not watch `generation` (or wait the
30 days, in which they load their renewed certificates anyway). No service then sees a
peer certificate from a CA it does not trust yet, and no data is lost. A year before the
active CA ends, `setup`, `start` and `pki renew` stage a new one on their own.

The new key and certificate are written next to the old pair and moved into place only
once both exist; a run that fails halfway leaves the old CA as it was, and a run cut off
between moving the key and the certificate is finished by the next one. If the CA key no
longer matches the CA certificate (a file replaced by hand), the next run makes a new CA,
keeps the old certificate in the bundles for 90 days and issues every certificate again;
it says so and writes an audit row (`pki.ca_repair`).

Only one run writes at a time: `setup`, `start`, `addon start`, `pki renew`,
`pki rotate-ca`, `pki purge` and the bundle import take an exclusive lock on
`<config>/pki/.lock` and wait up to two minutes for another run to end.

## A CA of the company PKI

The CA that issues the certificates can be an intermediate of the company PKI:

```bash
papaia-ctl pki rotate-ca --cert=issuing-ca.crt --key=issuing-ca.key --chain=root-and-intermediates.crt
papaia-ctl pki rotate-ca          # step 2, once the services have loaded the new bundle
```

The certificate must be one CA certificate (`CA:TRUE`, `keyCertSign`) that matches the key,
is valid now and outlives the leaf lifetime; an RSA key needs at least 3072 bits, an EC key
is fine. A key with a passphrase is not supported. When the CA is not self-signed,
`--chain` must hold its issuers up to the root, and the chain must verify; without it the
import is refused. The first `rotate-ca` stages the imported CA like a new one of its own
(step 1); its root goes into every bundle, the CA and its intermediates follow every leaf.
The key is copied into `<config>/pki/ca/` and the source files are left alone; remove them
afterwards.

Every certificate below the company root is then trusted for TLS between the services;
the services still authorize a peer by the name in its certificate. A company CA is not
replaced by papaia-ctl on its own: a year before it ends, every run warns until its
successor is imported the same way. A retired company CA keeps its root in the bundles
until its last leaf has ended.

## Certificates issued elsewhere

With `PAPAIA_PKI_MODE=external` in the root `.env` papaia-ctl issues nothing and keeps no
CA. The operator puts the certificates into `<config>/pki/external/`:

```
<config>/pki/external/
  ca-bundle.crt                       the CA certificates the services trust
  <module>/<service>/tls.crt, tls.key       when the service asks for a server certificate
  <module>/<service>/client.crt, client.key when it asks for a client certificate
```

`<module>` is `core` or the add-on's name, as below `<config>/pki/`; `papaia-ctl pki status`
lists every service. Every run checks all of them before it changes anything: each
requested file is there, readable and not expired, matches its key (no passphrase), a
server certificate names every requested host name in `subjectAltName`, a client
certificate has the subject `CN=<service>`, and each verifies against `ca-bundle.crt`
for its use (`serverAuth`, `clientAuth`). When any of them cannot be used, the run names
every problem at once, changes nothing and stops with exit code 3. A good set is installed
like an issued one: owner, modes, `ca.crt`, `generation`, an audit row per service
(`pki.install`). Replace the files below `external/` to renew them; the next run installs
what changed. `pki rotate-ca` is refused in this mode. Switch the mode with the stack
stopped: the bundles and the certificates change in the same run.

## Company CA certificates

Mail server, SQL Server, registry mirror or an upstream identity provider may carry
certificates of a company PKI. Their root certificates go in **one** place:
`<config>/certs/trust/ca-bundle.pem`. It holds the platform CA and the company roots. A
service that connects to such a system mounts this file read-only and points
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` or `NODE_EXTRA_CA_CERTS` at it (Keycloak: its
truststore path); no service keeps a second list.

Two core services use the file for the upstream identity provider of a
[federation](federation.md), on top of the public CAs they trust anyway, with the host name
checked:

- Keycloak reads it as its truststore (`KC_TRUSTSTORE_PATHS`) for its calls to the provider
  (code exchange, keys);
- `papaia-lifecycle` trusts it for the status sync, which reads the provider's directory.
  Its calls to the stack's own Keycloak keep their own CA file.

A provider whose certificate comes from the company PKI is therefore trusted once its root
is imported as below; a provider with a certificate of a public CA works with or without
imported roots. Both services read the file at their start: after a later import, setup
names them and, when they run, the `docker restart` that loads the new roots. LiteLLM reads
it too while an [inference host of your own](model-gateway.md#an-inference-host-of-your-own)
is declared, and setup then names it as well. On another node the two services get the file
with their node bundle. The mail sender still uses its own
defaults, so a company root does not reach it in this release.

`papaia-ctl doctor` checks an https address of the platform catalog (check `modules`)
against this file alone, with the host name checked: its probe container gets the file
mounted read-only, and only for a batch with an https address. A module with a leaf of the
platform PKI (security profile `kritis`) passes; without the file, an https address is
not probed and the check names the missing file.

Give the roots to setup, as a PEM file with one or more certificates:

```bash
papaia-ctl setup --ca-bundle=/path/to/company-roots.pem
```

or answer the setup question *Company CA certificates* (empty: none). The file is checked
at once: only CA certificates (`CA:TRUE` in Basic Constraints), none expired, no private
key, at most 1 MiB. An unusable
answer is asked for once more; a second one stops setup without a change. With the flag, an
unusable file stops setup before anything is written. The imported roots are kept in
`<config>/certs/trust/company.pem`; a later `--ca-bundle` replaces them.

## The edge CA

With the bundled Nginx Proxy Manager and `tls: internal` (row 3 of the question round, or a
setup with switches), the host names at the edge get certificates of a CA of their own,
not of the platform CA ([ADR 0035](adr/0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md)).
Its root is the one certificate the operator distributes to browsers and hosts:

- `<config>/certs/edge-ca.crt` (mode 0644), the root to distribute. ECDSA P-256, ten
  years, `CA:TRUE, pathlen:0`. Its key is `<config>/pki/edge/ca.key` (0600, directory
  0700), read by papaia-ctl only: `certs/` is mounted into services, `pki/edge/` into
  none of them (only the manager, which runs papaia-ctl with the Docker socket, sees the
  whole configuration directory, as it sees the platform CA's key).
- Critical name constraints permit exactly the installation's base domain and app domain
  (locally `<env>.papaia.localhost` and `<env>.papaia-apps.localhost`); addresses are
  excluded. A certificate of this CA for any other name is refused by every client that
  trusts it, even one signed with its key by hand. Other domains replace the CA.
- One leaf per proxy host papaia-ctl creates (core and add-on interfaces, the Paperless
  route, the main address) in `<config>/pki/edge/leaves/<name>/`: `serverAuth` only, exactly the
  names of its host, 90 days. A host name outside the domains gets no leaf and a warning.
  A name longer than the 64 characters of an X.509 common name is carried in the subject
  alternative names only (which is all clients match); a base domain that long names the
  CA by a hash of the domains.
- `setup`, `start`, `addon start` and `pki renew` issue, renew (30 days or less left, or
  other names) and remove leaves; `npm-provision` (part of `start`) uploads them as custom
  certificates and sets them on the hosts. A certificate the operator set on a host stays;
  forcing https and HSTS are left as they are. Each issue, renewal, removal, upload and
  deletion is one `papaia.audit/1` row; a run with nothing to do writes nothing.

Check a host name with the root (local example, edge port 57143):

```bash
openssl s_client -connect 127.0.0.1:57143 -servername auth.itest.papaia.localhost \
  -CAfile "$PAPAIA_CONFIG_DIR/certs/edge-ca.crt" -verify_return_error </dev/null
curl --cacert "$PAPAIA_CONFIG_DIR/certs/edge-ca.crt" \
  https://auth.itest.papaia.localhost:57143/realms/papaia/.well-known/openid-configuration
```

With a PEM bundle as answer to row 3 there is no edge CA; the bundle is added in the proxy
as before.

## Checking the certificates

```bash
papaia-ctl pki status             # every certificate with its end and days left
papaia-ctl doctor                 # check `certs`
```

`pki status` exits 1 when a certificate needs a look: a service or edge certificate ends
within 14 days, the active or the staged CA within 90 days, or nothing has been issued yet
(`--json` gives the same list with `attention`). With renewal on a timer neither happens.

`doctor`'s `certs` check covers the Keycloak certificates, the Let's Encrypt certificates
of the Nginx Proxy Manager, the platform CA and a staged one, every service certificate,
the trust bundle, the edge CA and its leaves: a warning under 30 days left (for the platform
PKI under 14 days for a service certificate and under 90 days for its CA), a failure under
7 days or when one has expired.

## Deleting the issued files

```bash
papaia-ctl stop
papaia-ctl pki purge              # the certificates of the services
papaia-ctl pki purge --ca         # and the CA
```

`pki purge` deletes what the PKI wrote for the services (their directories, `ca-bundle.crt`,
`inventory.json`) and with `--ca` the CA, and takes the platform CA out of the trust bundle.
The company roots, the edge CA, the files below `external/` and any other file stay. It is
refused while a container of the installation runs, and asks before it deletes (without a
terminal it needs `-y`). The next `start` issues everything again, with `--ca` from a new CA.

## Distributed installations

The CA key never leaves the controller, and certificates are issued there only: by
`setup`, `start`, the add-on commands and the `pki` commands run on the controller. When a
run changes the certificates of a service placed on another node, it names the node and
the service in a warning: that service loads them only after its files are in place on
its node and it was restarted there. This version does not carry them over to other nodes.

## Commands and files

| Command | Effect |
|---|---|
| `papaia-ctl setup --ca-bundle=FILE` | Check and import company root certificates |
| `papaia-ctl pki status [--json]` | List the certificates with their end dates; exit 1 when one needs a look |
| `papaia-ctl pki renew [--force]` | Issue and renew what is due; `--force` every leaf |
| `papaia-ctl pki rotate-ca [--cert=F --key=F [--chain=F]]` | Stage a new CA (made here or imported), or make the staged one active |
| `papaia-ctl pki purge [--ca] [-y]` | Delete the issued files (and the CA) with the stack stopped |
| `papaia-ctl certs renew\|status` | Older names of `pki renew\|status`; `--ca` is `pki rotate-ca` |
| `papaia-ctl doctor` | Check `certs` includes the platform PKI |

| Root `.env` key | Default | |
|---|---|---|
| `PAPAIA_PKI_MODE` | `issue` | `issue`, or `external` for certificates issued outside papAIa |

| Path | Content |
|---|---|
| `<config>/pki/` (`PAPAIA_PKI_DIR`) | CA, bundle, inventory, one directory per service |
| `<config>/pki/.lock` | Held by the run that writes the PKI |
| `<config>/pki/ca/` | The active CA (`ca.key`, `ca.crt`, `chain.crt`), a staged one (`next.*`), the retired ones; papaia-ctl only |
| `<config>/pki/external/` | With `PAPAIA_PKI_MODE=external`: the operator's certificates |
| `<config>/certs/trust/ca-bundle.pem` | The one trust bundle: platform CA and company roots |
| `<config>/certs/trust/company.pem` | The imported company roots |
| `<config>/certs/edge-ca.crt` | The edge CA's certificate; distribute it |
| `<config>/certs/local-ca.crt`, `keycloak.crt` | The bundled Keycloak's local CA and server certificate |
| `<config>/keys/local-ca.key`, `keycloak.key` | Their keys (directory 0700): the CA key is mounted nowhere, Keycloak's key into Keycloak alone |
| `<config>/pki/edge/ca.key`, `ca.json` | The edge CA's key and domains; papaia-ctl only |
| `<config>/pki/edge/leaves/<name>/` | The leaf of one proxy host (`tls.crt`, `tls.key`) |
| `<config>/pki/edge/npm-certificates.json` | The ids of the uploads in the proxy |

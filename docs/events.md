# Event deliveries between add-ons

Contract generation 23 (`tools/lib/events.py`).

An add-on that emits the events of one of its `exposes` entries (the provider, for example
the Paperless add-on with `document.added@1`) and an add-on that receives catalog events
(the consumer, for example Flow) need a shared signing secret and the receiver's address.
`papaia-ctl` makes the secret and renders it, with the address, into both add-ons' bundles.
No operator types a secret or a URL.

## The declarations

The kit's `exposes` entry is closed, so the declarations sit beside it in `papaia-app.yaml`.

Provider:

```yaml
requires:
  addon_api: [23]
exposes:
  - id: paperless.documents
    events:
      - {name: document.added, version: 1, ...}
events:
  send:
    - entry: paperless.documents        # an own exposes entry that declares events
      url_env: PAPERLESS_EVENTS_TARGET_URL
      secret_env: PAPERLESS_EVENTS_SECRET
```

Consumer:

```yaml
requires:
  addon_api: [23]
exposes:
  - id: flow.links
    kind: rest
    address: {service: flow-link-receiver, port: 8080}
events:
  receive:
    entry: flow.links                   # an own exposes entry with an address
    path: /links/{entry_slug}/events    # placeholders: {provider} {entry} {entry_slug}
    secret_env_prefix: FLOW_EVENT_SECRET_
```

`{provider}` is the provider's add-on name, `{entry}` the entry id (`paperless.documents`),
`{entry_slug}` the id with `-` for `.` and `_` (`paperless-documents`), the link name Flow
derives from the entry.

A receiver whose listener is no `exposes` entry names its service instead of `entry`
(exactly one of the two). That is needed when the listener is no API of the catalog: papaia
Flow takes the events of add-ons at the relay `flow-link-in`, which only forwards bytes to
its receiver and is no `exposes` entry, so there is no catalog address to name. `service`
must be a service of the add-on's own `docker-compose.yml` (no other host, address or URL),
`port` 1 to 65535, `scheme` `http` or `https`:

```yaml
events:
  receive:
    address: {service: flow-link-in, port: 8446, scheme: http}   # scheme defaults to http
    path: /links/{entry_slug}/events
    secret_env_prefix: FLOW_EVENT_SECRET_
```

The core writes that address as the catalog writes one for an `exposes` entry: the
service's container name, and under module TLS (`kritis`) `https` with a name the
service's certificate covers. A service without such a name gets no address under
`kritis`: no delivery, and `events list --check` names it. This is the case of papaia Flow's
`flow-link-in` in 1.13.0, which has no certificate: under `kritis` no event reaches Flow.
The consumer must have an `exposes` section, so that it is in the catalog.

A declaration is a malformed manifest, refused by `addon check`, `install`, `start` and
`upgrade` even with `--force`, when it has an unknown field, names no own `exposes` entry
or (`address`) no service of its own compose file,
names an entry without events (`send`) or without an address (`receive`), names both
or neither of `entry` and `address` (`receive`), lists an entry
twice, uses an environment key twice or a key the core owns (`PAPAIA_PROJECT`, ...), or the
path has another placeholder. A core below generation 23 refuses the add-on as
`INCOMPATIBLE`.

## What the core renders

For each `send` entry of an active add-on and the active add-on that receives, at `setup`,
`start`, `addon install`, `addon start` and every add-on verb that changes the
registration:

| What | Where |
|---|---|
| The signing secret: 32 random bytes in base64, made once (sticky) | `security/events/<entry>/<consumer>/secret` (folders 0700, file 0600) |
| The receiver's address: scheme, host and port of the receiving entry's catalog address, then `path` with the placeholders filled | `url_env` in the provider's bundle `.env` |
| The secret | `secret_env` in the provider's bundle `.env` |
| The secret, one key per provider entry: `<secret_env_prefix><ENTRY>`, `ENTRY` the entry id in upper case with `_` for `.` and `-` | the consumer's bundle `.env` |

A Compose service gets only the variables its `environment:` names, and the keys above
depend on the providers installed. A receiver that passes its secrets to a service
declares `secrets_env` as well (optional; not a key the core owns and not starting with
`secret_env_prefix`): the core writes every secret of the consumer into that one key,
sorted by entry, the entries separated by `;`:

```text
FLOW_EVENT_SECRETS=paperless-documents:<secret>;other-entry:<secret>:<previous>:<not after>
```

Each entry is the entry slug (the id with `-` for `.` and `_`, the `{entry_slug}` of the path),
the secret and, while a rotation window is open, the old secret and the end of the
window in Unix seconds. Without a delivery the key is empty. There is no escaping: none
of the parts can contain `;` or `:` (slugs are `[a-z0-9-]`, secrets standard base64 of 32
bytes, the end decimal digits). A stored secret file that is not exactly such a value is
never passed on, in this key or any other: the delivery is left out with a warning and
`events list` shows it as `invalid`.

The provider appends `/<event>` to the address. Under the `kritis` security profile the
address is `https` under a name the receiver's certificate covers, as in the catalog.

One receiver per entry: when several active add-ons receive, the first by name gets the
events, and a note names the others.

A bundle that changed takes effect when that add-on starts next. `addon start` renders
before the add-on's own `.env` is materialized, so the add-on being started gets the values
at once; for the other side a note names the command (`papaia-ctl addon start <name>`).

The network path is the add-ons' business: the provider joins the network on which the
receiver's service is reachable, typically with an optional docking onto the network the
consumer offers ([offered-networks.md](offered-networks.md), "Optional docking"). For an
`address` the core checks it: the service must be on a named network of the consumer
that the provider joins (`networks.join_addons[].network`), or `events list --check`
warns that the events cannot reach the receiver.

## A core profile as provider

A core profile sends the same way (Fidonis/papaia#867). Its send declaration is fixed in
`CORE_SENDS` of `tools/lib/events.py` instead of a manifest; the provider is
`core:<profile>` and its bundle the profile's own env file:

| Profile | Entry | Bundle | Keys |
|---|---|---|---|
| `rag` | `qdrant.ingest` (the ingester) | `ai/rag/.env` | `QI_EVENTS_TARGET_URL`, `QI_EVENTS_SECRET`, `QI_EVENTS_SOURCE` (`urn:papaia:addon:qdrant-ingest`), `QI_EVENTS_CA_FILE` (`/certs/trust/ca-bundle.pem` for an https receiver, empty otherwise) |

**Source.** The CloudEvents source of a delivery to a receiver of the catalog is
`urn:papaia:addon:<entry slug>` (the entry id with `.` as `-`), the same for add-ons and
core profiles: the receiver derives the link from the entry (`/links/{entry_slug}/events`)
and refuses a structured CloudEvent with any other source (Flow: `wrong_source`). The core
renders it into the source key of a core send; an add-on sets it itself.

A core send counts only while its profile is on for the installation and the profile's
`exposes.yaml` declares the entry with `events`. While it does not, or while nobody receives
its events, the render adds nothing to the profile's env file and empties the keys it once
wrote there. A change takes effect at
the next `papaia-ctl start`.

The ingester's entry `qdrant.ingest` declares `document.added@1`, `document.updated@1` and
`document.removed@1` (`data_class_max: internal`) in `src/ai/rag/exposes.yaml`, and the
pinned qdrant-ingest 1.4.0 sends them (Fidonis/papaia#864, Fidonis/papaia#868). The ingester
runs on `papaia-rag-net`. While the send counts, the core override of the receiving add-on puts
`qdrant-ingest` on every internal network with a name that the receiver's own service
(`events.receive.address`) is on, except the add-on's app network and egress network: for
Flow that is `<project>-papaia-flow-modules`, where `flow-link-in` listens
(`gen_override.core_event_dockings`, ADR 0048 decision 15). `addon start` and `start`
recreate the ingester with it; nothing else of the profile joins, and the ingester reaches no
other service of Flow on that network but its relays. While the send does not count,
nothing is written.

## When a side goes away

When the provider or the consumer is switched off or uninstalled, or drops its
declaration, the next render removes the secret and its folder, empties the provider's two
keys and drops the consumer's key. The provider sends nothing while its target is empty.

## Audit

Every creation and removal of a secret is one `papaia.audit/1` row in the host's audit
journal (`event_secret_created`, `event_secret_removed`) with the provider, the entry and
the consumer. A secret value never appears in a row, a log line or the output of
`papaia-ctl`.

## `papaia-ctl events list`

```text
papaia-ctl events list [--json] [--check] [--config-dir=PATH]
```

Read only. One row per delivery: provider entry, its events, the consumer, the target
address, the secret file and its age in days. A stored secret that no delivery uses is
listed as `stale` (the next start removes it); a delivery without a valid secret as
`missing` or `invalid`. A receiver's own service (`address`) without an address, for
example without a certificate name under `kritis`, or out of the provider's reach is a
warning. With `--check` the command exits 1 when there is one of these and prints each as
`WARNING:`. Neither `events list` nor `doctor` ever shows a secret, not even in part.

## Delivery

What travels is the add-ons' business, along the delivery contract of the platform kit:
CloudEvents 1.0 structured JSON, signed with HMAC-SHA256 over the message id, the
timestamp and the body (Standard Webhooks headers `webhook-id`, `webhook-timestamp`,
`webhook-signature`), at least once, deduplicated by the receiver on the event id. A
delivery is bound to its pair by the secret: the core makes one secret per provider entry
and receiver, so a signature made for one pair never verifies at another.

papaia Flow's receiver binds more: it also signs the target of the delivery,
`<id>.<timestamp>.<link>/<event>`, a line feed, then the body (Flow ADR 0115), and the
Paperless relay signs that way for it. A sender to Flow signs in that form.

## `papaia-ctl events rotate`

```text
papaia-ctl events rotate --entry=ID --consumer=NAME [--overlap-hours=N] [--config-dir=PATH]
```

Replaces the secret of one delivery. The old one moves to `previous` in the same folder,
with the end of the overlap window (`--overlap-hours`, default 24, at most 336) in
`previous-not-after`; both 0600. The provider's bundle gets only the new secret. The
consumer's bundle gets the new one and, until the window ends, the old one:

| Key in the consumer's bundle | Value |
|---|---|
| `<secret_env_prefix><ENTRY>` | the new secret |
| `<secret_env_prefix><ENTRY>_PREVIOUS` | the old secret |
| `<secret_env_prefix><ENTRY>_PREVIOUS_NOT_AFTER` | the end of the window, `YYYY-MM-DDTHH:MM:SSZ` (UTC) |

A receiver accepts a signature made with either secret while the window is open and only
the new one afterwards. Start the receiver first, then the sender, as the command prints:
events the sender signed with the old secret before it restarted still verify. The first
render after the window ends removes the old secret from the folder and from the bundle.

The rotation is one `event_secret_rotated` row in the audit journal (provider, entry,
consumer, end of the window), the removal of the old secret one
`event_secret_previous_removed` row; neither carries a value. `events list` shows the end
of an open window.

# The audit store

`papaia-audit` is the one place that keeps the audit events of the stack. Every module and
every server writes its events in the format `papaia.audit/1` into a local outbox and
delivers them to `papaia-audit`; nothing else stores or serves audit events. The store is
append-only: one hash chain per source, signed chain heads, and a verification job that
names the first event that no longer fits.

The service is always on (profile `audit`, like the single exit). `papaia-ctl setup` keeps
the profile in `COMPOSE_PROFILES`; `papaia-ctl start` creates the certificates, passwords and
the signing key before the containers start and never replaces existing ones.

Reading is described under [Reading](#reading), retention and the deletion lock under
[Retention](#retention), the export under [SIEM](#siem).

## Containers, networks, ports

| Container | Networks | Purpose |
|---|---|---|
| `papaia-audit` | `papaia-audit-net`, `papaia-audit-ingest-net`, `papaia-audit-idp-net` (Keycloak only, for the permission report; and its egress network while a SIEM target is set) | ingest and read API on `:8443` (mutual TLS), `verify`, `heads`, retention, SIEM export |
| `papaia-audit-schema` | `papaia-audit-net` | one shot before `papaia-audit`: creates the store and sets the role passwords |
| `papaia-audit-db` | `papaia-audit-net` | PostgreSQL 17, volume `papaia-audit-pgdata` |

`papaia-audit` and `papaia-audit-schema` run the core's own image
`ghcr.io/fidonis/papaia-audit`, pinned by digest and signed like every other image (see
[`compatibility.md`](compatibility.md#own-images-of-the-core)); nothing of the checkout is
mounted into them. The image carries the service, the schema and the Python packages, which
are wheels pinned by hash (`src/infra/audit/requirements.txt`).

Both networks are `internal: true`. No port is published. The database is reachable from
`papaia-audit` and `papaia-audit-schema` only; no add-on may attach `papaia-audit-db` or
`papaia-audit-schema` (`papaia-ctl addon check` refuses such a manifest). Sources reach `papaia-audit:8443` on `papaia-audit-ingest-net`.
Like the manager and the single exit, the service runs on the controller of a distributed
installation, because it mounts its certificates and secrets from the configuration
directory.

## Ingest

`POST https://papaia-audit:8443/v1/ingest`, `Content-Type: application/x-ndjson`, 1 to 500
lines, one event per line, ascending `source_seq`. The platform kit's audit writer sends
exactly this; its contract (outbox, retries, acknowledgements) applies unchanged.

**Who may deliver.** The TLS handshake requires a client certificate issued by the ingest
CA of this installation. The source of every event is the common name of that certificate,
and the certificate counts only while its SHA-256 fingerprint is listed for that source in
`service/sources.json`. Anything else is refused:

| Situation | Answer |
|---|---|
| no client certificate, or one from another CA | TLS handshake fails |
| certificate of the CA, but not listed (replaced or never issued through `papaia-ctl`) | `403`, `audit.unknown_source` |
| path other than `/v1/ingest`, wrong content type, no or too large length | `4xx`, `audit.invalid_request` |

**What is stored.** Lines are handled in order. A line is stored only when it

- is a JSON object of at most 16 KiB with no duplicate keys, no fractions and no `NaN`,
- passes the `papaia.audit/1` submission schema (unknown fields, token-shaped values,
  impossible dates and the fields `source`, `seq`, `prev_hash` and `hash` are refused),
- names its own source in `writer` (`<source>` or `<source>/<component>`), and
- carries the next `source_seq` of the source (the highest stored plus 1, or 1; after
  [`audit continue`](#a-source-that-started-over-audit-continue) the number the source was
  continued at).

A line whose `source_seq` is already stored with the same event is a repeated delivery: it
is acknowledged with the `seq` it already has and not stored again. The same event means the
same JSON value: every member with the same value; the order of the members, white space and
escaping do not matter. A `source_seq` that holds another event, or that belongs to an
earlier numbering of the source, is refused
([A source that started over](#a-source-that-started-over-audit-continue)). At the first
line that is not stored the request ends; the lines before it are acknowledged (`200`,
`{"acknowledged": [{"source_seq": …, "seq": …}]}`). When already the first line is refused,
the answer is `422` with `{"error_code": "audit.invalid_submission" |
"audit.unsupported_format" | "audit.source_seq_gap" | "audit.source_seq_conflict"}`; with
the database unreachable it is `503`. A gap in `source_seq` means that the store lacks rows
the source numbered. `papaia-audit` never fills it in and never goes on by itself: an operator
accepts it on the record ([A source with missing rows](#a-source-with-missing-rows---accept-gap)).

The service logs reason codes, sources and line counts only, never an event.

### A source that started over: `audit continue`

A source numbers its rows itself, with a counter it keeps next to its outbox. When that
counter goes back while `papaia-audit` keeps the rows, the next rows carry numbers that are
taken:

* an add-on removed with its volumes and installed again under the same name,
* only the database of an add-on restored from a backup,
* after a full restore of an installation that was running during the backup: every source
  that delivered rows between its own copy and the copy of the audit database, which is
  archived last. Several sources can be affected, those of the core (`papaia-work`,
  `papaia-me`, `litellm`, `papaia-ctl`) and those of add-ons.

`papaia-audit` refuses such a row with `422` `audit.source_seq_conflict`. Nothing is
quarantined and nothing is removed: the rows wait in the outbox of the source. `doctor siem`
fails and names the source and the refused number until an event of the source is stored
again, or until 7 days after its last attempt. A number that is refused again after such an
event (two senders write under one name) stays named until 7 days after its last attempt,
also while the source goes on. Rows the source sends again that are already stored are still
acknowledged.

To store the waiting rows:

```sh
papaia-ctl audit continue --source=papaia-connect --at=1 \
    --reason="Add-on neu installiert, die Datenbank begann leer"
```

`--at` is the refused number `doctor siem` names. The command starts a new numbering of the
source there. The reason (20 to 1000
characters) is required and kept in `audit.numbering`; in the same transaction
`papaia-audit` writes one `config_changed` event of its own (writer `papaia-audit/config`,
operation `audit_source.continue`, `object_ref` `audit_source` `<source>@<source_seq>`, `sub`
the host account that ran the command as `host:<name>`, without the reason). The source
delivers at its next attempt. `seq` and the hash chain continue, and the earlier events stay as they are; `(source, seq)` names an event, while
`source_seq` can repeat after a continuation. The command takes only the number
`doctor siem` names at that moment: with any other number, also one of a refusal that is no
longer reported, it fails and changes nothing.

Every refusal also stays in `audit.source_refusal`: one row per source, numbering and
number, with the first and the last attempt and the time the source went on or was
continued. Its rows are never removed; it is a table of the store, not part of the hash
chain.

After the restore of a backup taken while the installation ran, no row is lost: the audit
database is archived after every source, so it holds all they had delivered by then, and what
waited in an outbox is sent again or is stored already. A source is refused from its first new
event on. Once the platform runs:

1. `papaia-ctl doctor siem` names each refused source and its number. A source that has
   written nothing since the restore is not named yet: ask again after it was used.
2. Run `papaia-ctl audit continue` once for each source named, with its number; the order of
   the sources does not matter. For `papaia-ctl` itself, run `papaia-ctl audit deliver`
   afterwards.
3. `papaia-ctl doctor siem` again, until it names none.

A backup made by 1.15.0 or earlier archived the audit database before other sources. Restored,
it can lack rows that a source had delivered and no longer holds. That source is refused for a
gap ([A source with missing rows](#a-source-with-missing-rows---accept-gap)). Make a new backup
after the upgrade.

A source has one writer. Two installations of an add-on that deliver to the same store share
its numbering and one of them is refused: remove one of them before continuing the source,
otherwise the other one is refused next. A row with a number an earlier numbering used, or
the one after its last, is refused the same way, not as a gap, so a source that was
continued away from (the wrong installation was kept, or the right backup restored
afterwards) can be continued back. The store cannot tell such a row from one that follows
rows removed from the outbox: after a continuation, a gap whose number lies in the range of
an earlier numbering is answered as a taken number too. Check that the source really was
set up again or restored before continuing it; `audit.numbering` and the `config_changed`
event keep the jump visible.

No sender of the core and no release of the platform kit's audit writer needs a change for
this: they hold their rows on every refusal other than `audit.invalid_submission`.

### A source with missing rows: `--accept-gap`

`papaia-audit` refuses a row whose number is higher than the next one with `422`
`audit.source_seq_gap`, and nothing of the source is stored from there on. The rows in between
were numbered by the source, but the store does not hold them. Two things can cause this, and
the store cannot tell which:

* the audit database is older than the source: a backup of 1.15.0 or earlier was restored, or
  only the audit database was restored, and the source has already dropped the rows it had
  delivered,
* rows were removed from the outbox of the source.

`doctor siem` fails and names the source, the last stored and the refused number and how many
rows are missing, under the same conditions as for a taken number. Find out why the rows are
missing before anything else: where a newer copy of the audit database or of the outbox exists,
restoring it brings them back, and continuing does not.

When the rows are gone for good, `audit continue` stores the waiting ones. Without the switch it
names the missing range, changes nothing and ends with exit status 2; with it, the source goes on:

```sh
papaia-ctl audit continue --source=papaia-connect --at=9 \
    --reason="Restore of the backup of 2026-12-28, made by 1.15.0" --accept-gap
```

Nothing is filled in. The gap stays visible for good:

* `audit.numbering` holds the missing range (`missing_from`, `missing_until`), the reason and the
  host account (`continued_by`),
* the `config_changed` event has the operation `audit_source.accept_gap`, the range in
  `object_ref.id` (`<source>@<source_seq>:missing:<from>-<until>`), the number of missing rows in
  `detail.count` and the host account as `sub`. It is part of the hash chain of `papaia-audit`
  and goes to the SIEM like every event,
* `audit.source_refusal` keeps the refusal with its `reason` (`gap`, or `taken` for a taken
  number), the number that was expected and the last one stored.

The command takes the switch only for a source that is refused for a gap; for a taken number it
fails with it and changes nothing. Only the number `doctor siem` names is accepted, and a source
that was never refused cannot be continued. As for every `audit continue`, one person at the host
decides; the four-eyes setting does not apply.

### Rows papaia-audit refuses

A row `papaia-audit` refuses with `422` and `audit.invalid_submission` can never be stored,
and since the next row must carry its `source_seq`, it would hold every later row of the
source for good. The deliveries of the model gateway (`litellm`) and of `papaia-ctl`
therefore move such a row out of the way, without rewriting the outbox (here for
`litellm`; `papaia-ctl` the same with its own files and writer `papaia-ctl/audit-delivery`):

1. It appends one entry to the quarantine next to the outbox,
   `$PAPAIA_CONFIG_DIR/audit/outbox/litellm.quarantine.jsonl` (format
   `papaia.audit-quarantine/1`: `source_seq`, the refusal code, the time of the
   quarantine, the line, its SHA-256 and the marker row), and syncs it.
2. It sends the marker alone under the same `source_seq`: an `operation` row of the source
   itself (writer `litellm/audit-delivery`, `sub`, `azp` and `service_account` the source,
   `identity_kind` `service`, `catalog_id` `litellm.audit_outbox`, operation
   `audit_outbox.quarantine`, effect `write`, `object_ref` `audit_row`/`<source_seq>`,
   `result` `error`, `error_code` the refusal code, `detail.statement_hash` the SHA-256 of
   the refused line and `detail.bytes` its length; the correlation id of the refused row
   when it is a valid one). The chain stays gapless and records that a row was replaced,
   never its content. The existing event `operation` and `detail` fields are used; the
   schema is unchanged.
3. Once `papaia-audit` took the marker, the delivery goes on with the next row. Until the
   outbox is emptied, the marker is sent in place of the refused line, also after a
   restart.

Two fields of the marker read differently from an ordinary row. Its `time` is the time of
the quarantine, not of the refused row; the original row, with its own `time`, is in the
quarantine entry (and in the archive), which `detail.statement_hash` names. That field
holds the SHA-256 of the refused outbox line, not of a database statement: `detail` takes
no other key for a hash (`additionalProperties: false` in the schema, which is
byte-identical to the platform kit's and is not extended here), and the
`audit_outbox.quarantine` operation says which reading applies.

**What is never quarantined.** Only a refusal that names the row itself moves it. Any
other answer holds the rows where they are, and the delivery tries again with backoff:

* `audit.unsupported_format`: the row has a format the running `papaia-audit` does not
  know yet. That is version skew (a `papaia-audit` older than its sources, for example in
  the middle of an upgrade), not a bad row; the rows go once `papaia-audit` is current.
* A gap (`audit.source_seq_gap`, [`--accept-gap`](#a-source-with-missing-rows---accept-gap)),
  `403` and `503`.
* A taken number (`audit.source_seq_conflict`): the rows are intact, the numbering of the
  source started over ([`audit continue`](#a-source-that-started-over-audit-continue)).
* A row refused while an upgrade is underway (the write lock of a staged upgrade,
  `$PAPAIA_CONFIG_DIR/state/write-lock.json`, which the gateway sees in its read-only
  state folder; for `papaia-ctl` also the version-skew lock `upgrade.lock` of a
  distributed installation). During an upgrade, sources and `papaia-audit` may briefly
  disagree about what is valid; quarantining then would replace rows that are fine.
  Error `upgrade_underway`.
* The circuit breaker: from the third quarantine within an hour (counted from the times
  of the entries, so a restart does not reset it) further refused rows wait, error
  `quarantine_limit`. Several refused rows in a short time point to a fault of the
  writer, the certificate or `papaia-audit`, not to single bad rows; nothing more is
  replaced until the operator has looked. The rows wait, none is lost; the breaker opens
  again once the hour has passed, or at once with `papaia-ctl audit quarantine
  --source=<source> --resume`. An entry counts from one hour ago up to five minutes
  ahead of now, so an entry dated further ahead (a clock set back) never holds it.
* Not counted by the breaker: rows a core before 1.12.0 wrote into papaia-ctl's outbox
  outside the schema. Its PKI wrote `result: "success"` (the schema knows `allowed`,
  `denied` and `error`) and, on `pki import-trust` and the import of a company CA, an
  object id that was a sentence; the edge proxy's provisioning wrote the object id
  `certificate <n>`; the support bundle wrote an operation without `identity_kind`, `azp`
  and `catalog_id`. Nothing delivered papaia-ctl's outbox then, so an upgraded host still
  holds them, and `papaia-audit` refuses them. They are quarantined like any refused row,
  unchanged: a delivery never edits a row, and the marker in `papaia-audit` records each
  by its SHA-256 and length. Their entries carry `"legacy": true` and do not count toward
  the breaker, so an upgrade does not
  hold the rows behind them. A row is legacy only in exactly the shape 1.11.1 wrote
  (`audit_outbox.LEGACY_ROWS`): writer `papaia-ctl/pki` with `result: "success"`; writer
  `papaia-ctl/npm-provision` with an object of type `certificate` whose id is
  `certificate <number>`; writer `papaia-ctl/support-bundle` with event `operation`, an
  object of type `support_bundle` and `identity_kind`, `azp` and `catalog_id` all null;
  writer `papaia-ctl/post-restore` with event `sessions_revoked` (the schema knows no
  such event; now `post_restore_applied`), operation `post_restore.not_before` and an object of type `realm`.
  The gateway's own outbox has one such shape: from 1.10.0 to 1.11.1 its class guard
  wrote the refusal of a key without a usable alias with `sub`, `service_account` and
  `azp` null (writer `litellm/class-guard`, event `operation`, operation `model.request`,
  `catalog_id` `litellm.model_request`, `identity_kind` `service`, `result` `denied`).
  The gateway's delivery marks those entries legacy itself (`papaia_hooks.legacy_row`,
  the same rule as `audit_outbox.LEGACY_ROWS["litellm"]`; a test keeps the two alike).
  No writer of this version writes any of these shapes (a test holds every writer the
  suite runs to that), so a current writer's refused row always counts.
  `doctor audit_outbox` warns on them like on any entry; look at them (`papaia-ctl audit
  quarantine`) and archive them with `papaia-ctl audit quarantine --source=<source>
  --archive`.
* A full quarantine (64 MiB, with room for one more entry kept free), error
  `quarantine_full`. The rows before the refused one are still delivered; the refused
  one and the rows after it wait. Archive the quarantine (below) to make room.

When the marker is refused as well, the fault is not the row's (for example rows delivered
with the certificate of another source): the entry is taken back, by its content and
under the lock of the quarantine, so an archive running at the same time loses nothing,
and the rows wait as before. A marker that is refused later holds the delivery with
`marker_refused`.

**Clearing a hold.** The holds above clear themselves once their cause is gone; no file
is edited by hand. `papaia-ctl doctor` (check `audit_outbox`) names a breaker that holds
and fails on a full quarantine; the gateway logs the reason
(`papaia_audit_delivery: failed quarantine_limit (audit.invalid_submission), rows held`),
`papaia-ctl audit deliver` prints it for `papaia-ctl`.

* `upgrade_underway`: finish the upgrade (`papaia-ctl upgrade`) or go back as it says;
  the write lock ends with it.
* `quarantine_limit`: list the entries (`papaia-ctl audit quarantine`), fix what makes
  the rows invalid (usually a writer that is older or newer than `papaia-audit`; update
  the two together), then either wait for the hour to pass or continue at once with
  `papaia-ctl audit quarantine --source=<source> --resume`. That writes one audit row of
  papaia-ctl (operation `audit_quarantine.resume`) and then appends a resume line to the
  quarantine (format `papaia.audit-quarantine-resume/1`, kept by `--archive`) that names
  the row by its correlation id and `source_seq`: the entries before it no longer count,
  the delivery quarantines the next refused rows at its next attempt, and the breaker
  counts again from there. A row that cannot be written leaves no line and the command
  exits 2; a line that cannot be written after the row is recorded by a second row with
  result `error`, and the command exits 2. `doctor audit_outbox` warns on a resume line
  that no such row backs, since only `--resume` may reset the breaker: while the row
  waits in papaia-ctl's outbox the line must name that row (operation, correlation id,
  source); after its delivery the row is in `papaia-audit` (`papaia-ctl audit verify
  --source=papaia-ctl`), and the line's `source_seq` must lie below the outbox and within
  papaia-ctl's counter. Run as root in another account's configuration directory (a second host
  account with `sudo`), it writes the row and the line as the other papaia-ctl writers do
  there (lib/config_owner.py): nothing through a symbolic link, a new file 0600 and owned
  by the directory's owner, an existing one only when it is that owner's. `--archive` does not reset the breaker while it
  holds: it moves only entries whose row has left the outbox, and the outbox is emptied
  only once every row in it is delivered, which a held row prevents.
* `quarantine_full`: `papaia-ctl audit quarantine --source=<source> --archive`.
* `marker_refused`: the certificate the delivery uses is not the one of its source, or
  `papaia-audit` refuses the source's writer. Issue the certificate of the source again
  (`papaia-ctl audit cert <source>`; the gateway reads it at its next batch); with the
  next attempt the marker goes and the rows behind it follow.

**Recovery of a blocked installation.** Up to 1.11, a refusal of a key without a usable
alias was written with `null` actor fields, which `papaia-audit` refuses, and the gateway
held every later row (`papaia_audit_delivery: failed rejected (status 422
audit.invalid_submission)`). After the upgrade to 1.12.0 no outbox file is edited; the
delivery replaces such rows one by one. While the upgrade runs, it holds them
(`upgrade_underway`); after it, it quarantines every one of them at its next attempts
(one per attempt), since they are legacy rows (above) and the circuit breaker does not
count them, and the rows behind them follow. `doctor audit_outbox` warns while the
entries are in the quarantine. Look at them, then file them:

```sh
tools/papaia-ctl audit quarantine --source=litellm           # the refused rows: seq, code, hash
tools/papaia-ctl audit quarantine --source=litellm --archive # filed; the warning ends
```

A refused row of 1.12.0 itself still counts; from the third within an hour the breaker
holds as described above, also when legacy rows came before it.

**Seeing and filing the quarantine.** `papaia-ctl doctor` (check `audit_outbox`) warns
while a quarantine holds an entry, while the circuit breaker holds, fails while a
quarantine is full, and warns while the oldest row of an outbox has waited longer than
`PAPAIA_AUDIT_OUTBOX_WARN_MINUTES` for `papaia-audit`: a setting of the root `.env` like
every `PAPAIA_*` setting ([configuration.md](configuration.md)), 1 to 10080 minutes,
default 60; another value is a warning of the check, which then uses the default and
still fails on a full quarantine. The check reads the outboxes of the core. An add-on keeps
its rows in its own database, which papaia-ctl does not read: the line names the active
add-ons as not seen. A backlog in an add-on that has delivered before shows only there. `papaia-ctl audit quarantine [--source=litellm|papaia-ctl]` lists the
entries (`source_seq`, code, SHA-256, time; never the row). With `--archive` it moves the entries
whose marker `papaia-audit` already took to
`$PAPAIA_CONFIG_DIR/audit/quarantine/<source>-<time>.jsonl` (mode 0600; `-2`, `-3`, ... for a
second archive within the same second), with one row
(operation `audit_quarantine.archive`), and keeps those whose row still waits in the
outbox; the warning then ends. Run as root in another account's configuration directory,
it makes the folder (0700), the archive and its row as `--resume` does: nothing through a
symbolic link, each handed to the directory's owner, so a later `--archive` of that
account adds to the same folder. Keep the archive as long as the audit rows of that
period: its hash is the one in the marker.

The schema file `src/infra/audit/papaia_audit/audit.v1.schema.json` is a copy of the
`papaia.audit/1` schema of the platform kit, schema version 1.5.0 (kit 0.4.0); the test suite
runs the kit's submission vectors against the ingest. Revision 1.1.0 adds the optional token
time fields `token_iat`, `token_auth_time` and `token_remaining_s` (integers from 0, or
`null`); a value other than `null` is accepted only in the server's row of an operation
(`role` `server`, `event` `operation`). Revision 1.2.0 adds the events of the erasure journal
and their `detail` fields. Revision 1.3.0 adds the event `delegation_lifetime_changed` and its
`detail` fields `idle_days_old`, `idle_days_new`, `max_days_old`, `max_days_new` (whole days
from 1 to 365, all four or none, only in that event, required when the change was allowed);
the core writes it for every change of the delegation lifetime
([configuration.md](configuration.md#delegation-lifetime)), before the settings file; a
change whose file could not be written is followed by a row of the same correlation id with
`result: error` and `error_code: io`. Revision 1.4.0 adds the event `four_eyes_changed` with
`detail.four_eyes_old` and `detail.four_eyes_new` (`on`/`off`; a stored change carries both
and they differ) and the self-approval flag `detail.selbstfreigabe` (only `true`, only in an
allowed row); the core writes it for every change of `approvals.four_eyes` (README,
`settings`). Revision 1.5.0 adds the optional `detail` fields `class_old`, `class_new` (a
pair, only in `config_changed`, and different when the change was allowed) and
`operation_name` for a lowered or restored data class of a catalog entry, and the answer of
the person route (`$defs/person_operations_page`). Rows of earlier revisions stay valid.

## Hash chain and database

Each source has its own chain. `papaia-audit` assigns `seq` (gapless from 1) and computes

    hash = SHA-256(prev_hash || JCS(body))

where `JCS` is the canonical JSON of RFC 8785 and `body` is the submitted event. The first
event of a source has 32 zero bytes as `prev_hash`. One transaction at a time extends the
chain of a source (an advisory lock per source).

Table `audit.event`: `source`, `seq`, `source_seq`, `time`, `received_at`, `prev_hash`,
`hash`, `sub`, `event`, `correlation_id`, `catalog_id`, `result`, `body`; key
`(source, seq)`, indexes on `(source, source_seq)`, `correlation_id`,
`(event, time)` and `(catalog_id, time)`. The columns besides the chain fields repeat values
of `body` for searching; verification compares them with the body. `source_seq` is unique
within one numbering of a source: `audit.numbering` keeps one row per
[continuation](#a-source-that-started-over-audit-continue) (append-only, with the reason),
`audit.source_refusal` the refusals of taken numbers.

Roles in `papaia-audit-db`:

| Role | May |
|---|---|
| `audit_ingest` | execute `audit.append(source, event)` and `audit.source_refusal_record` (security definer) and the functions named below — no `SELECT`, no `INSERT` |
| `audit_read` | `SELECT` on `audit.event`, on the tables of retention and export and on `audit.numbering` and `audit.source_refusal`; on `audit.person_request` without the column `archive_key` |
| `audit_retention` | execute `audit.prune` and the operator's `audit.source_continue`, and write the retention run's own events (`audit.next_seq`, `audit.append_own`, `audit.setting_put`) — no `SELECT`, no `INSERT` |
| `audit_hold` | the two-person deletion lock of the read API: `audit.legal_hold_request_add`, `audit.legal_hold_request_reject`, `audit.legal_hold_confirm` (which appends the lock event itself), and the request events only (`audit.append_hold`: `approval_changed`, writer `papaia-audit/hold`); the requests for information and erasure (`audit.person_request_add`, `_decide`, `_advance`, `_take_key`, each appending its own event, writer `papaia-audit/person`) — nothing else |
| `audit_owner` | owns the database; its password is a secret of the database container and of `papaia-audit-schema` only |

Triggers refuse every `UPDATE` and `TRUNCATE` on `audit.event`, also for the owner, and
every `DELETE` outside `audit.prune` (see [Retention](#retention)). The owner can switch the
triggers off; such an intervention is not prevented but found by verification.

`audit_ingest` additionally executes the functions that move the SIEM read positions
(`audit.export_targets_set`, `audit.export_advance`) and records report confirmations
(`audit.access_confirmation_add`). `audit.legal_hold_set` and `audit.legal_hold_lift` keep
no grant: only `audit.legal_hold_confirm` (role `audit_hold`) calls them, after it checked
the second person (see [Deletion lock](#deletion-lock)).

## Verification and signed heads

```sh
papaia-ctl audit verify [--source=NAME] [--against=FILE] [--json]
papaia-ctl audit heads > heads-$(date +%F).jsonl
```

`verify` walks every chain (or one) and checks for each event: `seq` follows without a gap,
`prev_hash` is the hash of the event before, `hash` matches the canonical body, and the
search columns match the body. Output per source, exit status 1 if any chain is broken:

    papaia-flow: valid (1832 events, head seq 1832)
    papaia-data: broken at seq 17 (event changed)

A chain that someone with the owner's rights has rewritten consistently, or cut at its end,
still passes alone. `heads` prints one line that signs `(source, seq, hash)` of every
source's last event with the installation's Ed25519 key (`secrets/heads-signing-key`).
Keep these lines outside the host; `verify --against` checks the chains against them and
reports a chain as broken when it no longer contains a signed head. A heads line that this
installation did not sign is rejected. Without a copy outside the host, someone with root
on the host can rewrite chain and heads together.

Both commands run inside the `papaia-audit` container with the `audit_read` role.

The service does both on its own every full hour: it verifies every chain (one log line per
source, `valid` or `broken at seq n`) and appends a signed heads line to
`$PAPAIA_BACKUP_DIR/audit-heads/YYYY-MM-DD.jsonl` at the backup target, and sends it to the
SIEM target (`MSGID` `chain_head`) when one is set. The heads line is written and the
chains verified before it is sent; an unreachable SIEM target or a failure of one duty
(export, heads, verification, retention) is logged and stops none of the others. Keep the
backup target off the host, or use a SIEM: only then can a rewrite by someone with root on
the host be shown.

`papaia-ctl start` creates `audit-heads/` once per backup target and never creates the
target itself: the start stops while `PAPAIA_BACKUP_DIR` does not exist, and once the
folder was made, a missing folder means the target is not mounted.

After a retention run, a chain starts at its anchor (the last removed event): `verify`
checks the first remaining event against the anchor's hash, and the anchor against the
`retention_run` event that recorded it. An anchor that no such event names (moved by hand
to hide removed events) breaks the chain at the event after it. Heads signed before the
anchor are skipped; a head at the anchor must match it.

## Reading

Nothing but `papaia-audit` serves audit events: no module has a route of its own for them.
The read API runs on the same listener as the ingest, `https://papaia-audit:8443`, and
answers only these clients, recognised by their client certificate:

| Client | Routes |
|---|---|
| `papaia-manager`, `papaia-ctl` | `/v1/events`, `/v1/exports`, `/v1/person-queries…`, `/v1/access-reports…`, `/v1/legal-holds…` |
| `papaia-manager` | `/v1/person-requests`, `/v1/person-requests/<id>/confirm\|reject` (requests for information and erasure, see [person-requests.md](person-requests.md#requests-and-confirmation)) |
| `papaia-me` (page "Aktivität") | `/v1/me/reads`, `/v1/me/operations` |

The table says which routes a client certificate reaches, not which routes a release
calls. papaia-manager calls these:

| papaia-manager | Routes it calls |
|---|---|
| 1.8.1 (pinned by core 1.10.1) | `POST /v1/access-reports/build` (permission report), the person-request routes of the table above |
| 1.9.0 (pinned by core 1.11.0) | the same, and `GET /v1/events` for the page `/audit/modules/<id>`: the events of one source, with pseudonyms |

No release of papaia-manager calls `/v1/exports`, `/v1/person-queries…`,
`/v1/legal-holds…` or `POST /v1/idmap`. Its page "Audit-Log", with the export there, shows
the Manager's own audit file, not the events of `papaia-audit`.

Every request carries the bearer token of a person (`Authorization: Bearer …`), obtained by
token exchange for the audience `papaia-audit`: signed RS256 by the realm, issuer and
audience exact (one audience), not expired, with a session (`sid`; a service account's
token has none). The routes of the audit log further need the realm role
`papaia-auditor`; without it every route answers `403` (`forbidden_or_not_found`). The
routes of the permission report and the deletion lock check their own roles (below). Any
other client or path answers `404`. The realm sync grants the two exchange rights for this
audience itself, never through `pairings.yaml`: `papaia-manager` (effect `r`) while the
`audit` profile is on, and `papaia-me` (effect `x`) while `me` is on as well. Errors use the platform's error envelope
(`application/problem+json`: `class`, `code`, `message`, `hint`, `correlation_id`).

**Signing keys.** The service checks tokens against `service/token-keys.json` (format
`papaia.audit-token-keys/1`: the realm's issuer and its RS256 signing keys) and re-reads it
when it changes. With the `audit` profile and the bundled Keycloak, every `start` on one
host writes it in a step of its own after the Keycloak step (`audit token-keys
--when-audit`); an unchanged key set leaves the file alone, and a key set it cannot fetch
fails `start` with a message naming this step. After a rotation of the realm keys between
two starts, write it at once:

```sh
papaia-ctl audit token-keys
```

With an external Keycloak every `start` writes the keys as well, from the address in
`OIDC_ISSUER`. When the provider does not answer, `start` warns and goes on with the file of
the last run. It does not hear of a rotation there: run the command above after each one.

On a host where Keycloak publishes no port, the documents are fetched in the one-shot
container of the admin steps, which prints them and writes nothing: it runs under the
installation's `UID`, which cannot write papaia-audit's folder when papaia-ctl runs as
root. papaia-ctl writes the file itself, 0644. Without the file no token is accepted
(`503`): the manager cannot confirm a person request and the page "Aktivität" of
papaia-me shows nothing.

In a distributed installation papaia-audit runs on the controller, and the controller does
not reach Keycloak's admin port on another node. There `start` writes the file on the
controller after the nodes are up, with the keys from the realm's public address
(`OIDC_ISSUER`; discovery and key set need no account), whenever it started the controller
or Keycloak's node (`start --node=<another node>` leaves the file alone). When the realm's
public address does not answer, `start` ends with exit 3 and names this step; the services
keep running. After a rotation of the realm keys between two starts, and to retry, run on
the controller:

```sh
papaia-ctl audit token-keys --from-issuer
```

**Pseudonyms.** Rows show `P-` and eight characters instead of `sub`:
`base32(HMAC-SHA-256(key, sub))`, with the key `secrets/pseudonym-key` that only
`papaia-audit` holds. A pseudonym stays the same for a person; a new key would give every
person a new one, so `papaia-ctl` never replaces it. `client_ip` is left out as well.
An `object_ref` that names a person is shown the same way: its `id` becomes a pseudonym
when its type is `user`, `person`, `member`, `account`, `subject` or `principal`, or when
the id equals the row's `sub`. A ticket (below) reveals only its own person; every other
person in the rows it opens stays a pseudonym.

### Search and export

    GET /v1/events?source=&event=&catalog_id=&result=&correlation_id=&from=&to=&page_token=&limit=

`from`/`to` as `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS[.mmm]Z` (`from` included, `to` not),
`limit` 1 to 500 (default 100), sorted by time, source, seq; `next_page_token` continues the
list. Each row is in the stored form of `papaia.audit/1` (with `source`, `seq`, `prev_hash`
and `hash`); `hash` covers the stored body, which holds the real `sub`. Unknown or repeated
parameters answer `400`. Grouping or counting by person is not offered: `group_by`,
`count`, `count_by`, `per`, `aggregate` and `distinct` answer `403` (`AUDIT-READ-GROUP`).

`POST /v1/exports` with a JSON object of the same filters (without `page_token` and `limit`)
answers JSON lines of the same rows, at most 100 000; event `audit_exported` with the
number of rows.

### Person filter: reason and a second person

A filter by person (`sub`, `pseud` or `ticket`) needs a ticket. While
`approvals.four_eyes` is `on` (always in security profile `kritis`), nobody confirms their
own request. While it is `off`, the requester may confirm it alone; the event
`audit_person_query_confirmed` then carries `detail.selbstfreigabe: true` and the query row
`self_approved`. papaia-audit reads the setting from `service/approvals.json`, which
papaia-ctl writes before every start and on every change; without that file a second
person is needed ([ADR 0047](adr/0047-let-approvals-four-eyes-decide-every-host-approval.md)).

1. Auditor A: `POST /v1/person-queries` with exactly `person` (a pseudonym from the log or
   the `sub` of a person), `from`, `to` (at most 93 days) and `reason` (20 to 1000
   characters). Event `audit_person_query_requested`. An unknown pseudonym is `404`; a
   `sub` is taken as given, so the answer does not tell whether that person has events.
   Until the request is confirmed, A's views of it (the answer, the list, a rejection) carry
   no `person`: nothing links the named `sub` to its pseudonym before the second person
   has agreed.
2. Auditor B (another person with `papaia-auditor`) sees the open requests with reason in
   `GET /v1/person-queries` and decides with `POST /v1/person-queries/<id>/confirm` or
   `…/reject`. Confirming needs a sign-in of at most 5 minutes ago (`auth_time`), else `401`
   (`AUDIT-AUTH-FRESH`). Events `audit_person_query_confirmed` or `…_rejected`.
   When A confirms their own request, it is refused (`403`, `AUDIT-PERSON-SELF`, text
   "Sie können Ihren eigenen Antrag nicht bestätigen. …") and the refusal is the event
   `audit_person_query_rejected` with result `denied`; the request stays open.
3. For 60 minutes after the confirmation, A (and only A) reads that person's events of that
   period by name: `GET /v1/events?ticket=<id>` (optionally with `sub` or `pseud` of the same
   person and a narrower period) or the export with `"ticket"`. Then `403`
   (`AUDIT-PERSON-EXPIRED`). Open requests expire after 24 hours.
4. Every read and export with a ticket is the event `audit_read` (or `audit_exported`) with
   the number of rows; it is written before the answer, and without it there is no answer
   (`503`).

A request and a decision are stored in the same database transaction as their own event:
when the event cannot be written, the answer is `503` and nothing changed (no request, the
request still open).

The events of `papaia-audit` itself (source `papaia-audit`, writer `papaia-audit/read`) name
the acting auditor in `sub` and the request in `object_ref` (`person_query`, id). The
request with both persons, the period and the reason is kept in `audit.person_query` in the
same database: the reason is free text, which an event never carries. Rows are added and
decided only through database functions; a check of the table refuses a confirmation by
the requester as well.

### Permission report

papaia-audit builds the permission report ([permission-report.md](permission-report.md),
[ADR 0025](adr/0025-build-the-permission-report-in-papaia-audit.md)) for
`papaia-ctl report permissions` and the manager's audit page:

    POST /v1/access-reports/build   {"by": "person"|"system", "format": "json"|"csv"}

needs a person's token (with `sid`; a service account's token is refused) and the role
`papaia-auditor`; `papaia-admin` alone is not enough. Every call with a valid token is the
event `inventory_exported` (writer `papaia-audit/access`, `operation`
`access_report.person` or `access_report.system`, `object_ref` `access_report` with the
checksum, `detail.rows`), recorded before the answer; also a refused one (`result`
`denied`, `AUDIT-REPORT-403`) and a failed one (`result` `error`). Without the event there
is no report (`503`). The answer is the report itself (`application/json` or
`text/csv`), with the latest confirmation of every row (`last_confirmed_at`,
`confirmation_due`). `POST /v1/access-reports` (the release of a report built on the host)
is removed.

papaia-audit reads the `papaia` realm as the core account `svc-papaia-audit-report`
(client credentials with an ES256 client assertion; key in
`security/service-accounts/svc-papaia-audit-report/`, mounted read-only into papaia-audit
alone). The account holds `realm-management` `view-users` and nothing else; the realm sync
removes any wider right. papaia-audit sends GET requests only, to the report's paths below
`/admin/realms/papaia/users`, over `papaia-audit-idp-net` (internal, shared with Keycloak
alone, row K-21) and checks Keycloak's certificate against `keycloak-ca.crt` in the
service folder. What the account cannot read (clients, pairings, service-account owners,
session limits, the emergency account's id, the recertification period) the realm sync
writes into `infra/audit/service/access-report-inputs.json`, without secrets. Without that
file the build answers `503` `AUDIT-REPORT-INPUTS` ("run `papaia-ctl realm sync`"); when
Keycloak cannot be read, `503` `AUDIT-REPORT-SOURCE`.

    POST /v1/access-reports/confirmations   {"key": "person:<sub>"|"system:<audience>", "digest": "sha256:…"}

is the recertification of one row by the administration (role `papaia-admin`, else
`AUDIT-REPORT-ADMIN`), with the digest of the row it saw. While `approvals.four_eyes` is
`on`, nobody confirms their own row (`AUDIT-REPORT-SELF`, a `denied` event); while it is
`off`, one may, and the row (`self_approved`) and the event (`detail.selbstfreigabe`) say so. Each confirmation is stored in
`audit.access_confirmation` (rows are only added) together with its event
`approval_changed` (`operation` `access_report.confirmed`, `object_ref` `person` or
`catalog_entry`); both or neither.

From the host, `papaia-ctl` reaches the build and the confirmation through `docker exec` into the
container (`python -m papaia_audit access`, the request with the token on stdin), as the
client `papaia-ctl`; no other route is reachable that way.

### What the affected person sees

`GET /v1/me/reads` (through `papaia-me`, the person's own token, no role) lists each read
or export with a ticket about that person: time, the role `papaia-auditor` (never the name
of the auditor) and the period read. "Mein Bereich → Aktivität" shows it.

`GET /v1/me/operations` (the same client, token and rule) lists the person's own
operations, as the kit's contract for the activity of Mein Bereich describes them
(papaia-kit#103): the rows of the event `operation` whose `sub` is the person's, from
every source, written by the server that carried the operation out (`role` `server`) for a
person (`identity_kind` `person`), with the effect `write`, `send` or `delete`. Reads and
checks, the calling module's own row (`role` `caller`) and the rows of service accounts
are left out. Newest first:

    GET /v1/me/operations?limit=&page_token=

```json
{
  "operations": [
    {
      "time": "2026-12-14T09:30:12.418Z",
      "catalog_id": "espocrm.contacts",
      "operation": "update_contact",
      "effect": "write",
      "result": "allowed",
      "correlation_id": "0193c2a4-5f1e-7c3a-9b2d-4e6f8a1b3c5d",
      "object_type": "contact",
      "data_class": "partner_contact"
    }
  ],
  "next_page_token": null
}
```

Each entry holds `time` (the time at the source), `catalog_id`, `operation`, `effect`,
`result` and `correlation_id` with the values of the stored `papaia.audit/1` row (a field
the row leaves out is `null`), and, where the row has them, `object_type` (the `type` of
its `object_ref`, never the `id`) and `data_class`. The writing source, the calling client
(`azp`), the error code, the object's id, the row's values (`detail`, `context`), the
address (`client_ip`), the person's `sub` and the hash chain are never answered. `limit`
is 1 to 100 (default 50); `next_page_token` (opaque) continues the list with the older rows
and is `null` on the last page. Every other parameter, a filter by person, source or
effect too, answers `400`; grouping answers `403` as on `/v1/events`. Reading one's own
rows writes no event: it is no read about the person, and it reveals nothing the person
did not do.

## Retention

Events are kept for `PAPAIA_AUDIT_RETENTION_MONTHS` months (default 12, 6 to 36), counted
from their `time`. Every day at 03:30 UTC `papaia-audit` runs retention for every source,
with the role `audit_retention`; `papaia-ctl audit retention` runs it at once. A run
removes, per source, the longest run of events from the start of the chain that are all
older than the limit, and stops

- before the oldest event of a person under a deletion lock, and
- after the last event a SIEM target has taken (see [SIEM](#siem) for a target that is
  no longer configured).

`audit.prune` in the database checks all three limits again and refuses otherwise, so the
role can never remove a younger, locked or undelivered event. The last removed event is
kept as the source's anchor (`audit.anchor`); a source whose events were all removed
continues its chain from there, and a repeated delivery of a removed event is acknowledged
with its old `seq`. A removed event cannot be compared any more: a row with a number of the
numbering in force at or below the anchor counts as its repeat only when its `time` lies more
than 6 months before the removal (retention never removes a younger event), otherwise it is refused like every
taken number.

Each run writes one `retention_run` event per source that has an anchor or was held back
into the chain of `papaia-audit` (writer `papaia-audit/retention`, `effect` `delete`,
`detail.count` the number removed). `object_ref` is `audit_anchor` with
`<source>:<seq>:<hash>`; `operation` says what limited the run: `retention.prune`,
`retention.held_back.legal_hold`, `retention.held_back.siem_undelivered`, or
`retention.held_back.store_refused` when `audit.prune` refused the removal (for example a
lock set during the run); such a source keeps all its events until the next run, and the
run goes on with the other sources.

A changed retention or SIEM setting is recorded with one `config_changed` event per setting
(writer `papaia-audit/config`, `object_ref` `setting` with the name, such as
`audit.retention_months`), before the next run.

### Deletion lock

A deletion lock (`audit.legal_hold`) keeps every event of one person (`sub`). It is set and
lifted by two different persons with the role `papaia-legal-hold` and a reason of 20 to
1000 characters. While `approvals.four_eyes` is `off`, the person who asked may confirm
alone; the event carries `detail.selbstfreigabe: true`, the lock row `set_self_approved` or
`lift_self_approved`, and the database refuses such a confirmation without that flag in
the event. Lock rows are never
deleted, a lift is recorded in the row. Retention honours locks. No host command sets a
lock.

1. Person A: `POST /v1/legal-holds` with exactly `action` (`set` or `lift`), `person` (a
   pseudonym from the log or a `sub`) and `reason`, after a sign-in of at most 5 minutes
   ago (`AUDIT-AUTH-FRESH`). The body names no acting person: both come from the verified
   tokens. A second lock for the same person, or a lift without a lock, is `409`
   (`AUDIT-HOLD-409`). The request is stored in `audit.legal_hold_request` with the event
   `approval_changed` (writer `papaia-audit/hold`, `operation` `legal_hold.set.requested`
   or `legal_hold.lift.requested`, `object_ref` `legal_hold_request`).
2. Person B (another person with `papaia-legal-hold`) sees the open requests with reason in
   `GET /v1/legal-holds` (persons as pseudonyms, with the active locks) and decides with
   `POST /v1/legal-holds/<id>/confirm` (fresh sign-in) or `…/reject`. A confirmation by A is
   refused (`403`, `AUDIT-HOLD-SELF`, a `denied` event); the database refuses it as well.
   Open requests expire after 24 hours; the database refuses an older one as well, by its
   own clock.
3. The confirmation runs `audit.legal_hold_confirm` with the role `audit_hold`: it sets or
   lifts the lock (`set_by`/`lifted_by` = A, `set_confirmed_by`/`lift_confirmed_by` = B)
   and appends the event `legal_hold_set` or `legal_hold_lifted` itself (`sub` B,
   `object_ref` `person` with the locked `sub`), after checking that the event names B
   and that person. Without the event nothing changes (`503`); the role `audit_hold` cannot
   append a lock event without a change (`audit.append_hold` takes `approval_changed`
   only). This holds for `audit_hold` only: `audit_ingest` keeps `EXECUTE` on
   `audit.append` for the sources it serves, and `audit.append` does not yet refuse a
   `legal_hold_set` or `legal_hold_lifted` body with source `papaia-audit` (follow-up
   CORE-041-F5).

Without the role every route answers `403` (`AUDIT-HOLD-403`). `papaia-ctl realm sync`
creates the realm role `papaia-legal-hold`, never part of `papaia-admin`. An administrator
assigns it in Keycloak. A person's token carries it only through a sign-in client that
lists it in `visible_for_roles`. That is the administration's part (papaia-manager,
MGR-007).

### Requests for information and erasure

`audit.person_request` holds the requests of `papaia-ctl person export|erase` for a person
without an account: filed by the host (`python -m papaia_audit person`, reached only through
`docker exec`, no token), confirmed or rejected by the second person it names through
`papaia-manager` with a sign-in of at most 5 minutes ago, run by the host. The requesting
person cannot confirm (`AUDIT-PERSON-REQ-SELF`), and the database refuses it as well. For an
export, the confirmation returns a one-time passphrase; the store keeps only its scrypt key
until the run takes it. Events: `person_request_created`, `person_request_confirmed`,
`person_request_rejected` and one `operation` row (catalog entry `core.person`) per step of
the run, all with `object_ref` `{type: person_request, id}`. The flow is described in
[person-requests.md](person-requests.md#requests-and-confirmation).

## SIEM

`papaia-audit` is the only component that sends audit events out of the stack. Set the
target in the root `.env`:

| Variable | Meaning |
|---|---|
| `PAPAIA_AUDIT_SIEM_TARGET` | `syslog-tls://host[:6514]` (syslog RFC 5424 over TLS RFC 5425, octet counting) or `https://host[:port]/path` (`POST` of up to 500 JSON lines; 2xx means taken). Empty: no export |
| `PAPAIA_AUDIT_SIEM_PEN` | private enterprise number in the structured data, default `32473` (the example number of RFC 5612) |
| `PAPAIA_AUDIT_SIEM_IDENTITY` | `pseudonym` (default), `sub` or `upstream_oid` (only with a `syslog-tls://` target) |
| `PAPAIA_AUDIT_SIEM_BASIS` | with `sub` or `upstream_oid`: the agreement the export rests on (required) |
| `PAPAIA_OPERATIONS_MAIL` | one address for the warning mails (needs an active mail relay, profile `smtp`); empty: no mail |

A syslog message carries `APP-NAME` `papaia`, `MSGID` the event name and
`[papaia@<PEN> source="…" seq="…"]`; the message is the event in its stored form (with
`source`, `seq`, `prev_hash`, `hash`). With `pseudonym`, `sub` and person ids in
`object_ref` leave as `P-` and 8 characters of base32(HMAC-SHA-256(key, sub)), with the key
`secrets/pseudonym-key` that never leaves `papaia-audit`. With `upstream_oid` the
pseudonym stays and the structured data of the syslog header carries the upstream
provider's tenant and object id from the identity map as two more parameters,
`[papaia@<PEN> source="…" seq="…" tid="…" oid="…"]` (left out for a person the map does
not know), so the SOC can match events with the provider's sign-in logs. The message
itself stays the stored form of `papaia.audit/1`, which allows no further field; a JSON
lines target has no such header, so `upstream_oid` needs a `syslog-tls://` target
(`setup` and the service refuse it otherwise). With `sub`, `sub` leaves in clear
text. `client_ip` leaves with the sign-in events `login_failed` and `breakglass_login`
(and, with `sub`, with every event); otherwise it is left out. `hash` stays that of the
stored event, so it covers the stored identifiers, not the ones sent. A change of
identity or basis is a `config_changed` event.

The queue is the store: each target keeps a read position per source
(`audit.export_cursor`) that moves only after the target took a batch. After an outage or a
restart the export resumes from there, so an event can arrive twice but is never skipped;
receivers recognise a repeat by `source` and `seq`. Retention keeps events a target has
not taken.

A target that is removed from or replaced in the configuration is no longer sent to, but
it keeps holding back every event it has not taken: removing it is not a decision to
discard them. Only `papaia-ctl audit siem skip` releases them, with a reason recorded as an
event. Until then, retention records such a source as `siem_undelivered`.

### Backlog, thresholds and warning mail

There is no buffer of its own and no size limit: undelivered events stay in
`papaia-audit-db`, and retention holds them back. Every minute `papaia-audit` compares
each target's read positions with the chains (one range of the primary key per target and
source, so the cost follows the backlog, not the size of the store) and reads the fill
level of the volume of `papaia-audit-db` (mounted read-only into the service, only for
`statvfs`; the service cannot read a file in it):

| Finding | Result |
|---|---|
| oldest undelivered event older than 60 s, or deliveries failing for more than 60 s | `warn` |
| either for more than 10 minutes | `fail` and one warning mail |
| a target no longer configured that holds events back | `warn`, until `audit siem skip` |
| volume of `papaia-audit-db` 80 % full or more | `warn` |
| volume 95 % full or more | `fail` and one warning mail |
| a chain that does not verify (at the last hourly verification) | `fail` |
| a source refused for a taken number (`audit.source_seq_conflict`), up to 7 days after its last attempt | `fail` in `doctor siem`, no mail ([`audit continue`](#a-source-that-started-over-audit-continue)) |
| a source refused for missing rows (`audit.source_seq_gap`), up to 7 days after its last attempt | `fail` in `doctor siem`, no mail ([`--accept-gap`](#a-source-with-missing-rows---accept-gap)) |
| no hourly verification yet, or the last one older than 2 h | `warn` |
| `PAPAIA_OPERATIONS_MAIL` set without an active mail relay | `warn` |
| a running add-on that is an audit source, has had its certificate for more than 2 h and has no chain in the last hourly verification | `warn` in `doctor siem`, no mail: nothing was recorded there yet, or its rows wait in its own outbox |

Each mail goes once per outage to `PAPAIA_OPERATIONS_MAIL` through the mail relay
(`smtp-relay`, which then joins the network `<project>-papaia-audit-egress`; it never
joins `papaia-audit-net`), so it needs a SIEM target, whose network the relay joins. The
mail about a target carries the Manager's hint: "Audit-Weiterleitung gestört: Das Ziel
{ziel} nimmt seit {dauer} keine Ereignisse an. …"; the one about the volume: "Audit-Speicher
fast voll: Das Volume papaia-audit-db ist zu {prozent} % belegt. …". Sending is an
`operation` event of `papaia-audit/siem` (`siem.alert_mail` with `object_ref`
`siem_target`, or `store.disk_alert_mail` with `object_ref` `volume` `papaia-audit-db`;
effect `send`; result `error` with `mail_not_sent` when the relay refuses it, which is then
tried again a minute later). A sent mail is marked in `audit.alert_state` before its event
is stored, so neither a restart of the service nor a store that refuses the event brings
a second mail for the same outage; the mark is cleared once the target or the volume is
fine again. `doctor siem` reports the same findings:

    papaia-ctl doctor                  # check `siem`
    papaia-ctl audit siem status       # the service's report as JSON

The report also carries the measurements `papaia_audit_export_lag_seconds{target}`,
`papaia_audit_export_backlog{target}`, `papaia_audit_oldest_event_age_days`,
`papaia_audit_verify_ok{source}` and `papaia_audit_verify_age_seconds`; none of them names
a person. The verification in it is that of the last full hour (kept in
`audit.verify_state`); `papaia-ctl audit verify` walks every chain on demand.

Gaps in `seq` per source are part of that verification: papaia-audit assigns `seq`
without a gap and refuses a delivery whose `source_seq` skips one (the source sends it
again), so a gap in the store means an event is missing. The chain then does not verify,
which `doctor siem` reports as `fail`, not as `warn`: it is tamper evidence, not a delay.

### Releasing undelivered events: `audit siem skip`

    papaia-ctl audit siem skip --source=papaia-flow --until=1200 \
        --reason="Ziel neu aufgebaut, Ereignisse bis 1200 liegen im Archiv 2026-11"

moves the read positions of the source up to that `seq` for every target that has not
taken them, active or not (`--target=<name as doctor siem shows it>` limits it to one).
The reason (20 to 1000 characters) is required; without it the command and the store
refuse. Each moved position is kept in `audit.export_skip` with the reason and the number
of released events, and gives one `config_changed` event (`operation` `siem.skip`,
`object_ref` `siem_position` `<source>@<target>`, `detail.count`), in the same
transaction. The event does not carry the reason. Released events stay in the store
until retention removes them; they are only no longer sent.

### Identity map: `audit idmap`

The map holds, per person, the user name and the upstream provider's `tid` and `oid`. It
is filled through `POST /v1/identities`, which accepts only the client certificate of
`papaia-lifecycle` (at most 500 entries per call, each field checked, unknown fields
refused); an upstream id that moves to another person is taken from the first. Each call
is one `operation` event (`identity_map.put`, effect `write`, `detail.count`) in the same
transaction, without the entries. Until a
person is in the map, `audit idmap` answers only `sub` and the export sends no `tid` and
`oid` for that person. The map is read in two places only: by the export with `upstream_oid`, and for
one person at a time with a confirmed person filter:

    PAPAIA_AUDIT_TOKEN=<token of an auditor> papaia-ctl audit idmap --ticket=<id> --pseud=P-7Q2KXXXX
    PAPAIA_AUDIT_TOKEN=<token of an auditor> papaia-ctl audit idmap --ticket=<id> --tid=<tid> --oid=<oid>

The first answers `sub`, user name, `tid` and `oid` of the person behind the pseudonym,
the second the pseudonym of the person with that upstream id. Both answer only for the
person of the ticket, only to its requester and only within its 60 minutes (the
route `POST /v1/idmap` accepts the client certificate of `papaia-manager` as well; no Manager
release calls it). Each answer is a `pseudonym_resolved` event
with the direction in `operation` (`idmap.pseudonym_to_identity`,
`idmap.upstream_to_pseudonym`), and the affected person sees it under "Aktivität". All
pseudonyms at once are not offered. The token is read from the environment, never from
the command line.

A syslog connection is reused only while it is alive. Before every batch `papaia-audit`
checks whether the receiver or `papaia-egress` closed it and opens a new one if so; a
connection idle for 240 s is opened afresh as well (`papaia-egress` closes idle tunnels
after 300 s). RFC 5425 has no acknowledgement, though: a batch written into a connection
that breaks while the batch is underway counts as taken, and is lost if the receiver had
not read it. Where that matters, use an `https://` target, whose 2xx answer confirms each
batch.

The target is reached through `papaia-egress` only: while a target is set, `papaia-ctl`
puts `papaia-audit` on its own internal network `<project>-papaia-audit-egress` and allows
exactly that host and port at the exit (source `papaia-audit`). A target inside the stack is
refused; an internal address must be opened for the source `papaia-audit` like for an
add-on ([egress.md](egress.md)). A private CA of the target goes to
`service/siem-ca.crt`.

## Backup and restore

`papaia-audit-pgdata` is a volume of the core and part of every backup (the database is
paused while its volume is archived). It is archived last, after the configuration directory
and all volumes and folders of the core and the add-ons, in a distributed installation after
those of every node, so that it holds every row a source had delivered when it was archived.
`audit-heads/` lives at the backup target itself. After a restore the chains are at the state of the restore point: `verify --against` with heads
signed later names the events that are missing, and sources deliver again what they still
hold. A source whose counter lies behind the restored store, because it delivered while the
backup ran or because only the database of an add-on was restored, is refused from the first
new row on: `papaia-ctl doctor siem` names it, and
[`audit continue`](#a-source-that-started-over-audit-continue) stores its rows. SIEM read positions return
to the restore point too, so a target may receive events again.

## Certificates of the sources

```sh
papaia-ctl audit cert <source>
```

issues a client certificate (P-256, 825 days, `clientAuth`) for one source and lists its
fingerprint in `sources.json`; the previous certificate of that source stops working at the
next request. Sources: `papaia-studio`, `papaia-data`, `papaia-flow`, `papaia-assist`,
`papaia-me`, `papaia-work`, `papaia-connect`, `papaia-manager`, `papaia-lifecycle`, `papaia-egress`,
`papaia-audit`, `litellm`, `papaia-ctl` and every `mcp-*` audience of an add-on in the
naming register (`mcp-paperless`, `mcp-qdrant`, `mcp-mssql`, ...; see below). The
files land in `$PAPAIA_CONFIG_DIR/infra/audit/clients/<source>/` (`client.crt`,
`client.key` with mode 0600, `ca.crt` to check the server).

`litellm` is the model gateway ([ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)):
the class guard writes one row per refused request into the gateway's outbox
`$PAPAIA_CONFIG_DIR/audit/outbox/litellm.jsonl` (writer `litellm/class-guard`), and a
thread of the gateway delivers it on `papaia-audit-ingest-net` with the certificate of the
source, mounted read-only from its client folder: in `source_seq` order, at most 500 rows
per request, with the retries of the platform kit's writer. A row leaves the outbox only
after `papaia-audit` acknowledged it; once every row of the file is acknowledged, the file
is emptied in place and the counter `litellm.seq` next to it keeps the numbering. Without
a usable certificate, or while `papaia-audit` is unreachable, the rows wait in the outbox
and the gateway logs the reason code (`papaia_audit_delivery: failed …`), never a row. A
row `papaia-audit` refuses as invalid is quarantined and replaced by a marker
([Rows papaia-audit refuses](#rows-papaia-audit-refuses)).

`mcp-qdrant` is the audience of the RAG search server. While the core profile `rag` is on,
the core serves it itself (`src/ai/rag/exposes.yaml`), no add-on owns it, and `start`
issues its certificate into `infra/audit/clients/mcp-qdrant/` for `qdrant-mcp` (user 999).
From qdrant-mcp-rbac 0.7.0 on the server writes its rows into a SQLite outbox on the volume
`qdrant-mcp-audit` and delivers them on `papaia-audit-ingest-net`; 0.5.3 writes
none ([rag.md](rag.md#audit-rows-of-the-search-server)).

`papaia-ctl` itself is the source `papaia-ctl`: its commands write their rows into
`$PAPAIA_CONFIG_DIR/audit/outbox/papaia-ctl.jsonl` (counter `papaia-ctl.seq`, under an
flock while a command writes). While the `audit` profile is on, `start` issues the
certificate of `papaia-ctl` into `infra/audit/clients/papaia-ctl/` like those of the
profiles below; nothing is handed over, papaia-ctl reads the folder as the account that
runs it (a run as root gives the folder back to the owner of the configuration
directory). The delivery has the contract of the gateway's: `source_seq` order, at most 500
rows per request, a row leaves the outbox only once acknowledged, the file is emptied in
place under the writer's lock, refused rows are quarantined
([Rows papaia-audit refuses](#rows-papaia-audit-refuses)). It runs after `up` in `start`
(waiting up to 60 seconds for papaia-audit), at the end of every command that wrote rows
(best effort and silent, at most 5 seconds in all; an interrupt ends it quietly and the
command keeps its exit code; what has not gone by then waits for the next run) and with `papaia-ctl audit deliver` (exit 1 while rows wait; usable
from a timer). papaia-audit listens on its internal networks only, so the request is made
inside the running papaia-audit container: `docker exec -i <container> python3 -I -c
<fixed script>`, with the body, the certificate, the key and the CA on stdin; the key goes
into an anonymous in-memory file of that one process, never onto a disk of the container.
This adds no capability: whoever can run `docker exec` in papaia-audit can already act as
papaia-audit. Rows that cannot go wait in the outbox; `doctor audit_outbox` warns when they
wait longer than the threshold. Set `PAPAIA_CTL_NO_AUDIT_DELIVERY=1` to keep a command from
delivering (the test suite does).

### Rows of other nodes

In a distributed installation only the controller delivers, since only there `papaia-audit`
runs and `start` issues the certificate of `papaia-ctl`. The steps `start` runs on another
node write their rows into that node's own outbox
(`<node root>/config/audit/outbox/papaia-ctl.jsonl`): the realm sync on Keycloak's node,
the proxy hosts on the node of Nginx Proxy Manager. The controller takes those rows over,
so they reach papaia-audit as rows of the source `papaia-ctl`:

1. It reads the first rows of the node's outbox over the node channel (`audit-outbox-read`,
   at most 500 rows and 4 MiB at a time). Nothing changes on the node.
2. It appends each row it has not taken before to its own outbox. The row gets the next
   `source_seq` of that outbox; its time, correlation id and writer stay as the node wrote
   them. After a batch the controller writes one row of its own (writer
   `papaia-ctl/audit-delivery`, operation `audit_delivery.node_rows`, object
   `audit_node/<node>`, `detail.count`): the rows right before it came from that node. A
   row that does not follow on the last one taken from the node, because rows are missing
   or because the node was set up again and counts from 1, is preceded by one row with the
   result `error` and the code `node_seq_gap` or `node_seq_reset`.
3. It delivers its outbox as described above.
4. It has the node remove the rows papaia-audit acknowledged (`audit-outbox-drop`: the
   count and the SHA-256 of exactly those lines). Rows the node appended in the meantime
   stay, and so does everything when the lines are no longer the ones that were read.

`start` of a distributed installation does this after the nodes started, and so does
`papaia-ctl audit deliver` (exit 1 while rows wait or a node does not answer); the delivery
at the end of other commands does not. A row leaves the node only after papaia-audit
acknowledged its copy, so an unreachable node or store keeps it. The numbering is the
controller's, not one per node: papaia-audit counts `source_seq` per source and refuses a
number that holds another event, so a node that is set up again under the same name would
have its rows refused under a source of its own until an operator continued it.

The controller keeps what it has taken per node in `audit/outbox/nodes/<node>.json` (the
SHA-256 of each line still on the node, the `source_seq` it got, and the last `source_seq`
seen from the node), so a repeated run takes no row twice. A run that stops between
appending rows and saving that record takes the rows of that batch again: a row may reach
papaia-audit twice under two numbers, never not at all. Keep the folder with the backups of
the configuration directory. Only rows of format `papaia.audit/1` whose writer begins with
`papaia-ctl/` and that pass the schema of papaia-audit are taken (a refused row would be
quarantined, and three of them in an hour hold the delivery of the controller's own rows).
The rows that name a node (writer `papaia-ctl/audit-delivery`, operations `audit_delivery.*`)
are the controller's alone: a copy in a node's outbox is not taken.
Rows an earlier core wrote outside the schema ([Rows papaia-audit refuses](#rows-papaia-audit-refuses)) are taken as well and quarantined
unchanged, marked legacy, as on one host: nothing delivered a node's outbox before, so they
may head it after an upgrade. Any other row that fails, and every row after it, waits on the
node, which keeps warning in `doctor audit_outbox`: read the line in the node's outbox and
remove or correct it there, leaving the counter file alone. A node that is compromised can still
write false rows that pass, as it can issue false tokens when it runs Keycloak, which is
why the row after a batch names the node.
`doctor audit_outbox` on a node warns as before, and `doctor` on the controller names that
warning in the summary of the check `nodes`.

**The model gateway's rows.** The outbox of the gateway (`litellm.jsonl` and its quarantine
`litellm.quarantine.jsonl`) on another node than the controller is not taken over: its rows
wait on that node. Up to 1.15.0, from 1.10.0 on, every install of the node's bundle (every
`start`) replaced these files with empty ones. The gateway container that was running keeps
the replaced files until it is stopped, restarted or removed, which an upgrade does. Rows lost
that way cannot be restored. To keep the waiting rows, copy them before the next `start` on the
earlier release and before the upgrade, on the gateway's node: from the running container
(`docker ps --filter label=com.docker.compose.service=litellm` names it) with
`docker exec NAME cat /run/papaia-audit/litellm.jsonl`, and the same for the quarantine; where
it is not running, the files `<node root>/config/audit/outbox/litellm.*`.

`start` (on one host and in a distributed installation) issues the certificate of each
source of an enabled core profile itself, after the audit store's own material and before
the first container: `papaia-me` for the profile `me`, `papaia-work` for `work`,
`papaia-connect` for `connect`, `litellm` for `litellm`, `papaia-manager` for `manager`
(the confirmation of a person request is one of its rows: without the certificate the
manager refuses it). It issues one only when the folder holds no usable
certificate: a file missing, `ca.crt` not the current ingest CA, the certificate not
signed by it, expired, not for `clientAuth` with the source as common name, its key not
matching it, its fingerprint not listed for the source in `sources.json`, or one of the
three names not a single regular
file (a symbolic link, a hard link or a special file is never read and is replaced,
reason `not_regular`). A usable certificate is never replaced, so
`audit cert` stays the way to rotate one; sources of profiles that are off are never
issued by `start`, and the add-on sources follow the add-on (see "Module add-ons"
below). Switching a profile off does not revoke the certificate of its source (for every
core source alike): it stays listed in `sources.json` until `papaia-ctl audit cert
<source>` replaces it. Each issue prints one line and writes one
`papaia.audit/1` row (writer `papaia-ctl/audit-cert`, operation
`audit_cert.issue_<reason>`, object the source and the new fingerprint, never key material)
to the outbox of `papaia-ctl`; a start with nothing to issue prints and writes nothing. When
one cannot be issued, `start` stops with exit 2 before anything starts and names the source
and the cause. A service that stopped for want of its certificate is restarted by Docker
(`restart: unless-stopped`) and reads the mounted folder anew; `papaia-audit` reads the
changed `sources.json` without a restart. `me`, `work` and `connect` run on the controller of a
distributed installation only, so the folder `start` fills there is the folder the services
mount. The model gateway may run on another node: its key never leaves the controller, the
node gets an empty folder of its own, the gateway there reaches no `papaia-audit`, and its
rows wait in that node's outbox.

Which profiles count: those of `start --profiles`; without it, on one host, an exported
`COMPOSE_PROFILES`, which Compose also takes over the env file; otherwise the installation's
profiles in `$PAPAIA_CONFIG_DIR/.env`. A distributed start never takes an exported
`COMPOSE_PROFILES`, neither for the nodes nor here. A profile given with `--profiles` (or exported) that
no compose file of the core declares stops `start` with exit 2. One in `.env` (misspelt, or
dropped by a later release; Compose ignores it) does not: `start` names it and the file
with "remove it or run setup again" and goes on with the others.

Ownership: the services of `papaia-me` and `papaia-connect` run as uid 10001, those of
`papaia-work` as uid 999, with every capability dropped, and the key is 0600. The manager
runs as the host account `setup` writes into the root `.env` (`UID`, 1000 without it):
run as root, `papaia-ctl` hands its files to that uid. The gateway's image runs as root, which reads the
files whoever owns them: run as root, `papaia-ctl` keeps them root's (the folder 0711), and
otherwise nothing is said for `litellm`. When `papaia-ctl` runs as root, it hands the three files to the
service's uid (10001, 999 for `papaia-work`) and keeps the folder itself (root, mode 0711): uid 10001 opens the files by name but can
never add, replace or remove an entry, so no link it could plant is ever there for a later
run as root to follow. `audit cert` does the same for these two sources. Run as root, a
client folder that root does not own (or that others may write to) is first taken back
(root, 0700, without following a link) before anything in it is read; a client folder that
is itself a link stops `start` with exit 2. A usable certificate whose files are not handed
over yet is handed over without being replaced (one row, operation
`audit_cert.hand_over`). Run as another account, `start` leaves a folder already handed
over (root's, its key uid 10001's) alone. While the folder
belongs to that account and the services cannot read it, on Linux `start` warns and then
stops before it starts anything ([pki.md](pki.md)): run `sudo tools/papaia-ctl pki renew`
once, which hands the folders over as `start` as root does. A folder of a third account, such
as the empty one Docker creates as root for a missing bind mount, stops `start` with exit 2
and names it: remove it, or run `start` as root. Docker Desktop's file sharing on macOS does
not enforce the owner, so there nothing is said.

Module add-ons. Studio, Data, Flow and the assistant deliver their rows as the sources
`papaia-studio`, `papaia-data`, `papaia-flow` and `papaia-assist` (`audit.MODULE_SOURCES`;
only an add-on installed under one of these names whose manifest carries the same name).

MCP servers of add-ons. The sources of MCP servers (`audit.AUDIENCE_SOURCES`) are named
like the audience the MCP server serves: every audience of the naming register snapshot
(`tools/lib/names_register.json`) whose name starts with `mcp-` and whose owner is no part
of the core, such as `mcp-paperless`, `mcp-qdrant` or `mcp-mssql`. A tool server the
platform kit registers is a source once the core vendors that register; the list needs no
change of its own. An add-on becomes such a source by serving that audience: the one
active add-on whose `exposes` declares an entry with `audience: mcp-paperless` gets the certificate of `mcp-paperless`,
whatever the add-on is called (`paperless`, or an alternative add-on for the same archive).
The add-on's name plays no part, so an add-on that does not serve the audience never gets
its certificate, and neither does any add-on while two active add-ons declare the audience
(the catalog refuses that anyway) or while an enabled core profile serves it itself (the
`rag` profile serves `mcp-qdrant`). The add-on mounts `infra/audit/clients/<source>/`
read-only in its MCP service, reaches `papaia-audit` (preferably through [`networks.audit`](#an-audit-network-of-the-add-ons-own), else `networks.attach`) and keeps its own outbox. `addon
remove` and `addon uninstall` take the certificate back when no other active add-on serves
the audience then: its fingerprint leaves `service/sources.json`, which papaia-audit
re-reads at once, so further rows of that certificate are refused, and the folder is
removed (one row, operation `audit_cert.revoke`, effect `delete`, object
`<source>/<fingerprint>`). They do so before anything else changes: when the revocation
fails, the command stops with exit 2 while the add-on is still registered and active, and
running it again retries. After a `start` as root, papaia-audit's `service/` folder,
`clients/` and the client folder stay root's (a module's init reads the folder as root,
and nothing of papaia-audit's own material is handed to an account): run `addon remove`
and `addon uninstall` as root then as well. Run as another account, they name the folder
that is not theirs and stop with exit 2 before anything changes. `start` also revokes, in the step that issues the certificates,
every MCP source that holds a certificate while nothing serves its audience, so nothing an
earlier `remove` left behind stays valid. It does so only when that is certain: every
active add-on's manifest was read and none of them, nor an enabled core profile, declares
the audience. While a manifest cannot be read (a checkout that is missing) it revokes
nothing and says why, and an audience two add-ons declare keeps its certificate. Rows already stored stay
verifiable. A module source keeps its certificate when the module is removed, as before.

For both kinds, `addon install`, `addon start` and `start` (for every active one, in the
same step as the sources of the profiles) issue the certificate into
`$PAPAIA_CONFIG_DIR/infra/audit/clients/<source>/` by the rules above: only when the
folder holds no usable certificate, one line and one row per issue, and exit 2 with the
source and the cause when it cannot be issued; the add-on then does not start (after
`addon install` it stays registered, and `addon start` tries again). An `addon install`
before the first `start` creates the audit store's material first. The folder so exists
before the add-on's containers start, and Docker never creates it for root.

The bundle mounts the folder of its own source read-only, never `infra/audit/clients`,
which holds the keys of every source. Its init reads the folder as root and copies the
three files for the module's service user at every start, so the core hands nothing over:
run as root, `papaia-ctl` keeps the folder root's (mode 0700), and a later run as another
account leaves such a folder alone. A folder of a third account with any other mode (the
empty one Docker created for an earlier core) stops the step as for the profile sources.
`audit cert <source>` rotates the certificate; the add-on takes the new one at its next
`addon start`. In a distributed installation `papaia-ctl` fills the folder on the
controller only.

### An audit network of the add-on's own

`networks.attach: [papaia-audit]` puts `papaia-audit` on the add-on's `app_network`, where
it can reach every service of the add-on. From add-on contract generation 29 an add-on can
give it a network of its own instead:

```yaml
requires:
  addon_api: 29
networks:
  app_network: "${PAPAIA_PROJECT:-papaia}-crm-net"
  audit:
    network: "${PAPAIA_PROJECT:-papaia}-crm-audit"
    services: [crm-mcp]
```

The add-on's `docker-compose.yml` creates the network and puts the listed services on it,
next to the networks they need otherwise:

```yaml
services:
  crm-mcp:
    networks: [app, audit]
networks:
  audit:
    name: ${PAPAIA_PROJECT:-papaia}-crm-audit
    internal: true
```

The core attaches `papaia-audit` to this network and no other service; the tool server
reaches it there as `https://papaia-audit:8443`. `papaia-ctl addon check`, install, upgrade
and every render refuse the declaration, also with `--force`, when:

- `network` is not scoped to the add-on, or is another network of the add-on or of the core;
- the compose file does not create the network with `internal: true`, or names it `default`
  (every service without a `networks:` list would join it unseen);
- the compose file puts another service on it, or does not put a listed one there (a service
  in the network namespace of a listed one, by service or by container, counts as on it);
- the compose file uses `include` or `extends`, whose services cannot be checked;
- `networks.attach` is not a list, or names `papaia-audit` as well.

In a distributed installation such an add-on runs on the node of `papaia-audit`, as one
that attaches it does. A core below generation 29 reports the add-on incompatible.

## Host audit journal

Some decisions papaia-ctl takes on the host are recorded in the host's own journal,
`$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl` (mode 0600, one JSON line per
row, appended), not in the outbox: a check of images skipped with `--insecure-images`,
add-on images accepted outside the bill of materials and dropped again, each use of the
test trust anchor and of the test password file of the emergency account, the windows of
the Keycloak admin console, backups written and pruned, the backup encryption and its key
checks, the stages of a staged upgrade and its rollback keys, the erasure mirror, the
module actions and the erasure probe of a restore, `recover-snapshot`, the rotations of
the connect credentials and of the Paperless gate secret, the keys of the model
gateway, and each alert mail of the check run ([operator alerting](alerting.md)). The
journal stays on the host: it is never delivered to `papaia-audit`, and it is kept with the
configuration directory and its backups.

Its rows have a format of their own, `papaia.host-journal/1`, described by
[`tools/schemas/host-journal.v1.schema.json`](../tools/schemas/host-journal.v1.schema.json);
the test suite holds every writer to it. A row keeps the field names of `papaia.audit/1`
where they mean the same, but it describes the host, not a person or a service of the
platform:

| Field | Value |
|---|---|
| `format` | `papaia.host-journal/1` |
| `time`, `correlation_id` | UTC with milliseconds; one id per command run, on every row of that run |
| `writer`, `identity_kind` | `papaia-ctl`, `host` |
| `role`, `sub` | `operator` and null: papaia-ctl, on its own or for the account that runs it; `papaia-admin` and the person: a step a named person asked for (the admin console window) |
| `azp`, `catalog_id` | null |
| `operation`, `event` | the command or step, and what happened (a name such as `image_verification_skipped`, or a short phrase of the upgrade stages such as `write lock on`) |
| `effect` | `configure`, `write`, `delete` or `check` |
| `result`, `error_code` | `allowed` with no code; `denied`, `error` or `failed`, with the writer's code where it has one |
| `detail` | counts, names and references of the step; never a secret, a key or content |

There is no `source_seq`: the journal is not a delivery. A core before 1.13.0 wrote the
same rows with `"format": "papaia.audit/1"`, which they never were (`papaia-audit` would
refuse them); those lines stay as they are, and the readers of the journal (the restore
checks of the erasure replays) take both. Rows meant for `papaia-audit` go into the
outbox `outbox/papaia-ctl.jsonl` ([Certificates of the sources](#certificates-of-the-sources))
and are `papaia.audit/1`.

## Files

Under `$PAPAIA_CONFIG_DIR/infra/audit/`:

| Path | Content | Mode |
|---|---|---|
| `pki/ca.key`, `pki/ca.crt` | ingest CA (P-256, 10 years); the key is used by `papaia-ctl` only | dir 0700, key 0600 |
| `service/server.crt`, `server.key`, `ca.crt`, `sources.json`, `token-keys.json` | mounted read-only into `papaia-audit` | key 0600 |
| `secrets/db-owner-password` | Docker secret of `papaia-audit-db` and `papaia-audit-schema` | dir 0700, 0600 |
| `secrets/db-ingest-password`, `db-read-password` | Docker secrets of `papaia-audit-schema` (sets them) and `papaia-audit` (logs in with them) | 0600 |
| `secrets/db-retention-password` | Docker secret of `papaia-audit-schema` (sets it) and `papaia-audit` (retention) | 0600 |
| `secrets/db-hold-password` | Docker secret of `papaia-audit-schema` (sets it) and `papaia-audit` (deletion lock) | 0600 |
| `secrets/heads-signing-key` | Ed25519 key that signs chain heads | 0600 |
| `secrets/pseudonym-key` | key of the pseudonyms of the read API and the SIEM export; never replaced | 0600 |
| `service/siem-ca.crt` | optional CA of the SIEM target | 0644 |
| `heads-target` | the backup target `audit-heads/` was set up on | 0600 |
| `clients/<source>/` | certificate and key of one source | dir 0700 (0711 and root's once handed over), key 0600 |

Under `$PAPAIA_CONFIG_DIR/audit/`:

| Path | Content | Mode |
|---|---|---|
| `papaia-ctl.jsonl` | the host's audit journal (`papaia.host-journal/1`), never delivered ([Host audit journal](#host-audit-journal)) | 0600 |
| `outbox/litellm.jsonl`, `outbox/litellm.seq` | outbox and `source_seq` counter of the model gateway | 0600 |
| `outbox/litellm.quarantine.jsonl` | rows `papaia-audit` refused, each with its marker | 0600 |
| `outbox/papaia-ctl.jsonl`, `outbox/papaia-ctl.seq` | outbox and counter of `papaia-ctl` | 0600 |
| `outbox/papaia-ctl.quarantine.jsonl` | rows of `papaia-ctl` that `papaia-audit` refused (made at the first) | 0600 |
| `quarantine/<source>-<time>.jsonl` | quarantine entries filed by `audit quarantine --archive` | dir 0700, 0600 |

The database schema, function, triggers and roles are created by `papaia-audit-schema`
from `schema.sql` in the image (`src/infra/audit/papaia_audit/schema.sql`), in one
transaction, when the schema `audit` does not exist yet; `schema_read.sql` adds the person
queries of the read API in the same way when `audit.person_query` does not exist yet, and
`schema_retention.sql` adds retention, deletion lock and export positions when
`audit.anchor` does not exist yet, and `schema_access.sql` adds the role `audit_hold`, the
lock requests and the report confirmations when `audit.legal_hold_request` does not exist
yet, and `schema_numbering.sql` adds the refusal of a taken `source_seq` and the
continuation of a source when `audit.numbering` does not exist yet (each also on a store of
an earlier release). On every start it sets the passwords of
`audit_ingest`, `audit_read`, `audit_retention` and `audit_hold` from their secrets, so a
replaced password takes effect with the next start.

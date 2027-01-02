# Account lifecycle and revocation (papaia-lifecycle)

`papaia-lifecycle` makes the deactivation of an account take effect everywhere: when an
account of the `papaia` realm is deactivated or deleted, it ends the person's sessions,
removes every consent the person gave (offline sessions and with them the delegations of
Flow and the assistant) and puts the person on a signed revocation list that every module
reads. Every such change of a person, and every removed role or group, ended session and
reset or changed credential, also those the person makes on their own account, is a line
of the erasure journal `identity` at the backup target, so a restored snapshot cannot
bring it back (see [The erasure journal](#the-erasure-journal-identity)).

It is optional and needs the bundled Keycloak. Switch it on by adding `lifecycle` to
`COMPOSE_PROFILES` in `src/.env` (or the root `.env` of the configuration directory) and
run `papaia-ctl start`. The realm sync then sets up its service account.

## What it does

Every 10 s the service reads the admin events of the realm (`UPDATE`, `DELETE` and
`ACTION` of an account, removed realm and client role mappings and group memberships)
and its user events of the types `UPDATE_PASSWORD`, `REMOVE_CREDENTIAL`, `LOGOUT` and `LOGIN`
(what a person does on their own account). A `LOGIN` counts only for the emergency
account (its id in `breakglass-ids` next to the account key, written by `papaia-ctl
breakglass`): each is one audit row `breakglass_login` (`operation`
`lifecycle.breakglass_login`) and an `ALERT` line in the service log
([permission-report.md](permission-report.md)); other sign-ins are read past. For an
account that is now deactivated:

1. the person goes on the revocation list, `since` = time of the event;
2. `POST /users/{id}/logout` ends every session;
3. `GET /users/{id}/consents`, then `DELETE /users/{id}/consents/{client}` for each
   client removes every consent.

Step 3 is needed: logout alone leaves offline sessions alive, and a reactivated account
would get its old delegations back. After the three steps a refresh with an old offline
token fails, also after the account is activated again; the person grants delegations
anew. A deleted account goes on the list only (Keycloak removed its sessions with it).

Storing `LOGIN` widens what Keycloak keeps: since this release the realm stores a user
event for every sign-in of every person, with account, client, IP address and session.
It is kept as long as the other user events (`eventsExpiration`, 180 days unless the
operator set a retention, see [configuration.md](configuration.md#user-events-of-the-realm)).
The reason is the alert on the emergency account. Keycloak cannot store sign-ins of one
account only. papaia-lifecycle reads type, account and time of a sign-in and keeps nothing
of other accounts. Record the sign-ins in the records of processing.

Sign-ins and revocation events share one read position. A poll reads at most 2000 user
events (20 pages of 100). When more sign-ins wait, the admin events after the last
sign-in read wait for the next poll (10 s later). A burst of more than 2000 sign-ins
within one poll interval therefore delays revocations by one poll per 2000 sign-ins.
Reading `LOGIN` for the emergency account only (`user=<id>`, a separate stream with its
own position) removes both costs inside papaia-lifecycle; it is follow-up CORE-041-F6.

If a call to Keycloak fails, the entry stays on the list and the event is handled again
on the next cycle. An event that fails on 3 cycles in a row is *parked*: later events
(other deactivations) go ahead, the parked event is tried again on every cycle until it
succeeds, and health reports `parked_revocations` and warns while one is parked. Events
are read from where the last run stopped; on the very first start the last 60 s are read
as well.

Admin events are kept in Keycloak for 7 days (see below). If the service is stopped for
longer, events are lost; the reconciliation independent of events closes that gap.

Removed roles and groups, ended sessions and reset or changed credentials are written to
the journal only; the service does not act on them in Keycloak. Locks in a federated
company directory reach the service through its status sync
([federation.md](federation.md)). Not handled here: the signal to the modules'
`/internal/lifecycle` and replaying the journal (the core start gate).

## Reconciliation independent of events

Events can be missed: the service was stopped, Keycloak no longer keeps them, or an
account was deactivated in a directory behind Keycloak without any event. So at start
and then every hour (a failed round is tried again after a minute) the service also
reconciles without events:

1. **Gap revoke.** When the last successful read of the events is older than Keycloak's
   event retention (7 days), a deactivation followed by a reactivation inside that gap
   cannot be told apart from an active account. The service then removes every consent
   at a holder client (`flow-engine`, `assist-gate`, `papaia-messenger-gate`) of every member of `papaia-persons`,
   active or not, writes one audit row `lifecycle.gap_revoke` (the event
   `lifecycle_gap_revoke`: `detail.reason`, with the number of consents and of persons)
   and `papaia-ctl doctor lifecycle` warns for 7 days. The persons grant their
   delegations anew. Sessions in the browser are not ended. The gap revoke is recorded
   before it runs and repeated until it succeeds, so a successful read in between does
   not cancel it; it runs once per gap.
2. **Deactivated accounts.** Every deactivated member of `papaia-persons` that the
   service has not revoked yet, or that still holds a consent, is revoked as on the
   event (list, logout, every consent removed; `since` = time of the round). An account
   revoked once is not logged out again every hour.
3. **Accounts active again.** An account the service knows as deactivated (revoked by
   it, or listed with `account_disabled`) that is active again loses every consent
   created before the deactivation, on the update event or in the next round. A consent
   granted after the reactivation stays.
4. **Update events read late.** An update event of an account that reads active, read
   more than 60 s after it happened (the service was stopped, or Keycloak could not be
   read), may have been a deactivation undone before the read: admin events are stored
   without representations (see below), so the event does not say. The account then
   loses every consent at a holder client (`flow-engine`, `assist-gate`,
   `papaia-messenger-gate`) created before
   that event, one `lifecycle.consent_delete` row each. A delegation granted after the
   event stays; other consents stay. An ordinary change (name, mail) during a stop or a
   restart therefore also ends that person's delegations; they grant them anew.
5. **Accounts out of reach.** Accounts recorded as skipped (outside the group, see
   below) are read again; once the realm sync has put them back they are handled as
   above.

The round reads the members of `papaia-persons` page by page
(`GET /groups/<id>/members`, which the group permission's `view-members` allows; the
account may neither search accounts nor look the group up). The group's id is written by
the realm sync next to the account key
(`$PAPAIA_CONFIG_DIR/security/service-accounts/svc-papaia-lifecycle/persons-group`, mode
0600, not a secret) and read again on every round. Without it no round succeeds: run
`papaia-ctl realm sync` (every `start` runs it). While no round has succeeded, the
health check counts from the first start of this version (`started_at` in the state,
recorded once and kept across restarts) and fails 2 h after it, whether or not events
are read in between.

The tests: stop `papaia-lifecycle`, deactivate an account, start the service: the
person's offline session ends with the round at start (well within 300 s), and after
reactivation no delegation comes back. Stop the service, deactivate the account and
activate it again, start the service: the old delegation is invalid after the first
round (item 4).

**Not covered**: a deactivation and reactivation that both fall inside one poll
(10 s) while the service runs: the update events are read in time and the account reads
active. The service assumes Keycloak keeps admin events for 7 days (the realm sync sets
that); a shorter retention an operator set on the realm is not read, so a gap between
that value and 7 days is not detected as one. Keep the retention at 7 days or more.

An account outside the group `papaia-persons` (see below) cannot be read by the service
(Keycloak answers 403), so it is **not revoked**: for example a person someone removed
from the group by hand. The service writes one audit row (`lifecycle.revoke`, `result:
denied`, `error_code: http_403`), logs a note and counts the account in health
(`skipped_revocations`, accounts of the last 366 days). This gap is part of the residual
risk below: check the count, put the person back into the group (the next realm sync
does this) and deactivate the account again.

## The erasure journal `identity`

Account states must survive a restored snapshot (a backup, a VM or volume copy) just like
deletions in the modules. The service therefore writes one line per change to
`$PAPAIA_BACKUP_DIR/erasure-journal/identity.jsonl`, in the line format of the modules'
erasure journals, and keeps a local copy in its own volume `papaia-lifecycle-key`
(`erasure-journal/identity.jsonl`, not backed up). The journal at the backup target is
the reference: a snapshot of the host brings back an older local copy, not an older
target.

| Event | `kind` | `object_ref` | `reason` |
|---|---|---|---|
| account updated and now disabled | `account_disable` | `account` | `account_disabled` |
| account deleted (also: updated, then gone) | `account_delete` | `account` | `account_deleted` |
| realm roles of an account removed | `role_revoke` | `realm-roles` | `role_removed` |
| client roles of an account removed | `role_revoke` | `client-roles:<client id>` | `role_removed` |
| account removed from a group | `role_revoke` | `group:<group id>` | `role_removed` |
| sessions of an account ended by the administration | `session_revoke` | `sessions` | `sessions_ended` |
| password reset by the administration | `credential_reset` | `password` | `credential_changed` |
| credential (for example a second factor) removed by the administration | `credential_reset` | `credential:<credential id>` | `credential_changed` |
| user event `UPDATE_PASSWORD`: the person changed the password in the sign-in form (also when the account console or a mail leads there) | `credential_reset` | `password` | `credential_changed` |
| user event `REMOVE_CREDENTIAL`: the person removed a second factor or another credential | `credential_reset` | `credential:<credential id>` (`credential` without one) | `credential_changed` |
| user events `LOGOUT` of the account console (client `account`): "sign out all devices" or of one device | `session_revoke` | `sessions` | `sessions_ended` |

Keycloak writes one `LOGOUT` per session for "sign out all devices"; they are one entry:
`LOGOUT`s of the account console for one account less than 5 s apart (the window slides
with each one) are merged. The service keeps this only in memory, so after a restart, or
when a parked event is retried, a second `session_revoke` for the same sign-out is
possible; a replay repeats it harmlessly. A plain sign-out of one application (`LOGOUT`
of another client) is no entry, but like every user event read it moves the read
position, so many such sign-outs never hold back a later deactivation or deletion. Keycloak
also writes `UPDATE_CREDENTIAL` with every password change and `REMOVE_TOTP` with every
removed one-time code; the service reads neither, so each change is one entry. Measured
against Keycloak 26.7.0: a password change as a required action of the sign-in form, a
one-time code removed through the account API and "sign out all devices"; the way
through a forgot-password mail was not tried (no mail server in the test).

Each line is `{id, module, seq, kind, object_ref, subject_ref, at, reason}`, without
content. `module` is `identity`; `seq` rises by one per entry, without gaps;
`subject_ref` = HMAC-SHA256 of the account id under the installation key `erasure-hmac`,
so the journal names nobody in clear. The key is made once by `papaia-ctl setup`/`start`
(`render`) at `$PAPAIA_CONFIG_DIR/security/erasure-hmac` (mode 0600, mounted read-only)
and is part of the backup of the configuration directory, never next to the journal; do
not replace it, or old entries can no longer be matched to an account. `render` makes it
with the profile and also without it while an active add-on has erasure writers (see
*The modules' journals* below). The admin events
are stored without representations, so a role entry names the scope (realm roles, the
client, the group), not the single role. The service's own logout after a deactivation
is not a second entry, and neither is a change to an account that stays disabled (it is
revoked again, but the journal already holds its state; after a reactivation the next
deactivation is an entry again).

**Persons only.** Before a removed role, an ended session or a changed credential is
written, the service reads the account (`GET /users/{id}`). An account it may not read,
which is every account outside `papaia-persons` (service accounts, and an administrator
someone took out of the group), writes no entry, with a note in the log; an account that
is gone by then writes none either, its deletion is an entry of its own. The check is
made when the event is processed, not when it happened: removing someone from
`papaia-persons` writes no entry (afterwards the account can no longer be read), and
neither does a role, session or credential change processed after that removal. A
restored snapshot can therefore bring back such a membership and roles without an
entry. This is no gain of rights: membership of `papaia-persons` only puts the account
under lifecycle management. Deletions are
the exception: a deleted account cannot be read any more, so its `account_delete` is
written whatever group it was in.

The journal is written after the revocation. If the backup target cannot be written (not
mounted, full, damaged file), the revocation still goes ahead: the entry waits in the
local copy and is delivered on the next poll; meanwhile health reports `journal_pending`
and `journal_target` and warns. For the operator both are a failure of the erasure
journal, not a warning: until the entry is at the target, a restored snapshot can bring
the account state back. `papaia-ctl doctor` has no check of the journal in this version;
read the health output (`docker inspect` of `papaia-lifecycle`) and treat
`journal_pending` above 0 or `journal_target` other than `ok` as `fail`. An entry the
target receives under another `seq` than first handed out (the local copy was older than
the target) keeps that first number as `provisional_seq`. If the local copy itself cannot be written, the event is tried again
and parked like a failing revocation; later revocations go ahead, and health fails while
the local copy is damaged.

**The journal folder.** `render` (every `setup` and `start`) never creates the backup
target `$PAPAIA_BACKUP_DIR`: switch the profile on only when it exists (created, or the
external disk mounted). The first `render` with the profile creates the folder
`$PAPAIA_BACKUP_DIR/erasure-journal` (mode 0700) and records the target in
`$PAPAIA_CONFIG_DIR/security/erasure-journal-target`. From then on a missing folder means
an unmounted target (its empty mount point is left), so `render`, and with it `setup` and
`start`, stops with an error instead of making a new, empty journal on the host's own
disk: mount the backup target and run again. Only if the target was replaced by a new,
empty one, create the folder by hand (mode 0700); the service then writes its local copy
of the journal into it. Mount an external target before the first `setup` with the
profile: an empty mount point at that time cannot be told apart from a new target.
Compose does not create the folder either (`create_host_path: false`), so a target that
goes away between `render` and `up` keeps the container from starting. Of the backup
target the service sees this folder only. Each write is one audit line
(`lifecycle.journal`, object `erasure_journal` `identity:<seq>`, the correlation id of
the event; `error`/`journal_unavailable` when the local copy fails).

**The modules' journals.** The service is the only one that mounts the folder read-write:
it writes `identity` and `epoch` and compares every journal. Each add-on gets its own file
`<module>.jsonl` alone, created by `render` and mounted into its writer services under an
empty folder of their own; no add-on sees `epoch`, the core journals or the journal of
another add-on, and `doctor erasure_journal` fails for any other mount of the folder that
can write (README, *Each module reaches its own journal alone*). papaia-manager mounts the
backup target read-write for its restore points and gets the journal folder read-only over
it (`overrides/docker-compose.manager-erasure-journal.override.yml`, written by `render`
while the folder exists); a mount of a parent of the folder does not count where a deeper
mount covers the folder's place in the container. A journal the read-only folder cannot
take there (an add-on installed from the manager) is made by papaia-lifecycle, the one core
service that mounts the folder read-write: `lifecycle.py journal-create` through `docker
exec`, `{"module": "<name>"}` on stdin, creates `<name>.jsonl` empty with mode 0600 and
refuses a name of the core and a module whose entries `epoch` counts, as the render on the
host does. While papaia-lifecycle does not run, the render names the host step instead
(`papaia-ctl addon start <name>`).

`render` creates an add-on's journal only where none existed. When `epoch` counts entries
of the add-on and its file is gone (a restore without it, a lost file), an empty journal
would let `erasure-replay` finish with nothing to do and the erased persons come back. So
no journal is created (`journal_missing`), and that add-on alone stays down: `start` and
`addon start` refuse it with the message, its mount has no file, and `doctor
erasure_journal` fails naming the module. The core and the other add-ons start. An `epoch`
that cannot be read creates no journal either. Restore the journal from the mirror or
from the module's local copy, then start again.

When neither has it, the loss can be accepted, deliberately and once per module:

1. Stop papaia-lifecycle and the add-on: `papaia-ctl stop --profiles=lifecycle` and
   `papaia-ctl addon stop <name>`.
2. `papaia-ctl erasure-journal accept-loss --module=<name>` (without `--confirm`) says
   what the loss means and changes nothing: `<n> erasure entries of '<name>' are lost;
   persons erased in them may reappear in <name> and will not be erased again; re-run
   those erasures`. Below it, it lists the person erasures the core journals name (the
   entries `erase_subject` of `core-chat` and `model-gateway`): day and request id;
   `papaia-ctl person status <request>` names the person. The lost journal names persons
   only by an HMAC, so this list is the way back to them. An erasure that ran without the
   chat and gateway paths is not in it; the audit trail (operation `person.erase`) has
   every one.
3. `papaia-ctl erasure-journal accept-loss --module=<name> --confirm`.
4. Start again: `papaia-ctl start --addons`.
5. Re-run the erasures of the list that came after the restored backup (a new person
   request each, or the add-on's own erasure), so new entries stand in for the lost ones.
   Re-running one from before it does no harm.

`accept-loss` refuses, and changes nothing, without `--confirm`, while papaia-lifecycle
or a container of the add-on runs (or Docker cannot be asked; in a distributed
installation it asks, through `status`, the nodes the topology places papaia-lifecycle and
the add-on on, and a node that does not answer counts as running), while the journal exists,
and for a module `epoch` records no entries of. It writes one audit row first
(`papaia-ctl/erasure-journal`, operation `accept_loss`, object the module, `detail.count`
the entries `epoch` records); when that row cannot be written, nothing changes. Then it
creates the empty journal (0600, the account that owns the configuration directory).
`epoch` stays as papaia-lifecycle wrote it.

What the start gate then does:

* Without a restore (papaia-lifecycle had applied the lost entries): nothing is due for
  the module. The gate opens it and keeps its `seq` in `epoch`, and the backlog of every
  other module is replayed as before.
* Behind `papaia-ctl restore` from a backup taken before the lost entries: the gate opens
  the module too. papaia-lifecycle's own volume is not in the backup and survives the
  restore with what it had applied, so nothing is due for the module, although its
  restored data misses the lost deletions: the persons erased in them are back in the
  add-on (their accounts, their objects) until step 5. That is the decision accept-loss
  records and states before it acts.
* Behind a rollback of the whole host (a VM snapshot, which takes papaia-lifecycle's
  volume back as well) to before the lost entries: the module reports the seq of its
  restored data, below what `epoch` records. The gate keeps that module closed
  (`replay_failed`) and opens the core and the other modules. Bring back a copy of the
  journal, or restore the add-on from a point after its last entry.

The consequence of a loss accepted: the deletions in the lost entries are not replayed
again. A later restore to a point before them brings those persons' data in that add-on
back, and nothing reports it, unless they were erased again (step 5).

An add-on's writer services are the services of its reserved actions `erasure-replay`
and `person-erase` and the service behind its personal-area entry (`exposes` kind `me`).
Such an add-on reads the installation key in any case, so `render` makes the key for it
also while the profile is off; then the core binds no journal file, and the module keeps
its entries in its local copy until the profile is switched on. A directory Docker left
in place of the key (an add-on that started before the key existed) is replaced by the
key when it is empty; one with content stops `render`.

### Restore without the lifecycle profile

With the profile off there is no journal at the backup target: a module has only its own copy,
in a volume no backup holds. A plain `restore` leaves that volume alone. `restore
--restart-clean`, and so `rollback`, deletes it with every other named volume, and the copy is
`missing` afterwards, unless the add-on names that volume (below). Each of them and `recover-snapshot` leave the module's `erasure-replay`
due as ever, and the core decides what that comes to when the add-on starts (`start`, `addon
start`). This also settles a step an earlier core left due.

| At the backup target | What happens |
|---|---|
| Profile on | The module applies its journal at the target. A failure keeps the add-on down. |
| Profile off, no journal of the add-on was ever there | The action runs with `PAPAIA_ERASURE_TARGET=none`; see below. |
| Profile off, entries of the add-on: in its journal, counted in `epoch`, at the target recorded in `security/erasure-journal-target`, or in the mirror | The add-on stays down, the action does not run. Add `lifecycle` to `COMPOSE_PROFILES`, then `papaia-ctl start` and `papaia-ctl addon start <name>`. |
| Profile off, nobody can tell: the target or the mirror is not reachable, the folder cannot be read or was there once and is gone, `epoch` is damaged | The add-on stays down, the action does not run. Make it readable, then `papaia-ctl addon start <name>`. |

**The volume of the copy.** An add-on whose own copy lies in a volume of its own names it
on the service of its `erasure-replay` action:

```yaml
services:
  migrate:                                   # the service of `erasure-replay`
    labels:
      de.fidonis.erasure.local-copy: "1"
      de.fidonis.erasure.volume: "erasure"   # a key under `volumes:` of this file
volumes:
  erasure:
```

`restore --restart-clean`, and so `rollback`, then removes the add-on's containers, deletes its
other named volumes one by one and leaves this one in place; the module applies it afterwards.
A restore point that holds the volume does not overwrite it, unless it is empty. The volume has
to hold nothing but the journal: whatever else is in it survives a "clean" restore as well. A
label that names no key under `volumes:` deletes no volume of that add-on, with a warning; a
volume the restore point holds is still overwritten by it. The label counts also when
`papaia-app.yaml` cannot be read. Add-ons without the label are deleted as a whole, as before.

What the module answers to `PAPAIA_ERASURE_TARGET=none`:

| The module | Exit code and row | Result |
|---|---|---|
| Has the label `de.fidonis.erasure.local-copy: "1"` on the service of the action in its `docker-compose.yml`: it applies its own copy | 0, and its row `erasure_replayed` (JSON line on stdout, with `by_kind` and the `PAPAIA_CORRELATION_ID` of the run) has `detail.source: "local_copy"` and `detail.local_copy: "complete"` | Applied, the add-on starts |
| | 0, `detail.local_copy: "behind"` (the copy ends before the restore point) or `"missing"` (there is none) | The add-on starts with a warning |
| | 0 without that row, or any other exit code | The step stays due, the add-on down |
| Has no label | 0 | Applied, the add-on starts; with a warning when the row has `detail.journal_behind: true` |
| | 1 to 124 | This version cannot apply deletions without the target: the add-on starts with a warning |
| | 125 and above (Docker or a signal ended it) | The step stays due, the add-on down |

After `recover-snapshot` the warning always comes: the module's own copy came back with the
snapshot and does not know what was deleted since.

`post-restore` runs in every case: no delegation is valid after a restore, so a revoked one does
not come back either.

**A warning means that what was deleted in the add-on itself since the restore point may be
back** (papaia-flow: a run, notifications). Repeat it there. Erasures of persons are not among
it: `papaia-ctl person erase` refuses without the journal folder.

The audit trail names these objects where the add-on records them (papaia-flow: `run.erased`,
with the id of the run as object). A whole restore takes the audit database back to the restore
point as well; what came later is only in an export or your SIEM. A restore of one add-on
(`--only=addon:<name>`) leaves it alone.

Then confirm it: `papaia-ctl erasure-journal accept-loss --module=<name> --confirm` (without
`--confirm` it only says what is open). It writes one audit row (`accept_loss`). Until then
`doctor state_epoch` warns; the open cases are in `state/erasure-not-applied.json`, which no
restore replaces. The run itself is the audit row `module_action_run` with `detail.target:
"none"` and `detail.not_applied` (`omitted`, `behind`, `missing`, `snapshot` or null); a step
that was left out has the error code `erasure_replay_omitted`.

With the profile on, none of this is needed: switch it on before you rely on restores.
`recover-snapshot` needs the journal at the target; where there never was one it changes
nothing and ends with exit code 3.

### A journal at the target that ends too early

With the profile on, the module applies its journal at the target. Its row `erasure_replayed`
may say `detail.journal_behind: true`: the journal ends before the state of the module's data,
so entries are missing from it and what they deleted may be back. The add-on still starts.
`papaia-ctl` warns, keeps the case in `state/erasure-not-applied.json`, and `doctor
state_epoch` repeats the warning until it is confirmed with `papaia-ctl erasure-journal
accept-loss --module=<name> --confirm`. The row `module_action_run` then has `detail.target:
"kept"` and `detail.not_applied: "target_behind"`. Repeat the deletions whose entries are
missing before confirming.

`accept-loss` confirms one kind of case per run. A journal file that is gone is confirmed
first; the incomplete replay is named there and confirmed by running the command again.

### The journals of the core

The writer also accepts the core sources `core-chat` (`erase`, `erase_subject`) and
`model-gateway` (`erase`, `erase_subject`, `key_revoke`) in their own files; the deletion
of a person in chat and model gateway and the revocation of gateway keys write them.
After a restored snapshot, papaia-replay deletes there again ([replay.md](replay.md)).

`papaia-memory` writes and applies its own journal, `papaia-memory.jsonl`, like a module, and
mounts that file alone (`overrides/docker-compose.memory-erasure-journal.override.yml`). It
applies it at every start before it serves, whenever the file changed and after its database
was away, so the start gate counts its entries in `epoch` and never waits for them
([memory.md](memory.md#after-a-restore)).
When its journal is gone although `epoch` counts entries, `render` stops with
`journal_missing`: restore the file, or accept the loss as above (`--module=papaia-memory`,
with `papaia-ctl stop --profiles=lifecycle,memory` first).

A release before 1.16.0 knows neither this journal nor that of the workplace. When one of them
has entries since restore point R0, `papaia-ctl rollback` to such a release brings R0 back and
then ends with exit 3 and `erasure probe failed`; it names the journals before it asks for
confirmation. The same applies to the journal of the search server, which no release before
1.17.0 knows. How to go on:
[Löschprobe nach einem Rückweg](de/wiederherstellung.md#rückweg-nach-einem-upgrade).

### The journal of the workplace

The workplace (profile `work`) keeps its own journal, `erasure-journal/papaia-work.jsonl`,
written by `papaia-work-bff` like an add-on writes its own. It is kept when all of this holds:

- the profiles `work` and `lifecycle` are on,
- `PAPAIA_BACKUP_DIR` is set and the installation runs on one host,
- the pinned papaia-work is 0.6.0 or newer.

Otherwise an erasure or a deletion in the workplace is not applied again after a restore.
With the profile `work` on, `doctor erasure_journal` warns then: from papaia-work 0.6.0 on it
names which of the others is missing; about an older pinned version it warns only where the
others hold. An erasure of a person run while no journal was kept is in none, also after the
journal is switched on: after restoring a point from before that erasure, erase the person
again.

`render` then writes `overrides/core-erasure-journal.compose.yml`, which only a release with
the journal loads. In it,
`papaia-work-bff` runs as the account that owns the configuration directory (its image names
another user), reads the installation key and sees its own journal file, nothing else of the
backup target. At `/run/papaia-halt` it gets `state/signals/`, which holds only copies of the
halt file and the write lock ([halt.md](halt.md#in-the-core)), in place of `state/`, also where
the configuration directory belongs to root and the service runs as `0:0` without
capabilities. Its TLS key and its audit key are handed to that account with it. Its own copy
of the journal lives in the volume `work-erasure`, which no backup holds; the one-shot service
`papaia-work-erasure-init` hands that volume to the account at each `start`.

On Linux without root, `start` had the TLS and audit keys of `papaia-work-bff` handed to the
user of its image before. The first `start` with the journal therefore holds the workplace
until `sudo tools/papaia-ctl pki renew` handed them to the owner of the configuration
directory; the rest of the core starts. After an upgrade that stopped there, go on with
`papaia-ctl upgrade --resume`. Running `pki renew` before that upgrade does not help: the
release in place still hands the keys to the user of the image. An `upgrade` started from
papaia 1.16.0 or newer says so before it stops anything. Switching the profile `lifecycle` off
later moves the keys back: `start` then asks for the same command before anything starts.

`restore`, `rollback` and `recover-snapshot` leave `erasure-replay` and `post-restore` of
`papaia-work` due, like those of an add-on: every restore that writes `work-pgdata`, whole or
with `--only`, and `recover-snapshot` always. `start` stops the workplace, brings up its
database alone, runs both commands and only then starts the workplace. The first `start` with
the journal also marks them due when the journal at the target already has entries, for
example after an older release ran in between. `restore` and `rollback` record the two steps
before they write `work-pgdata`, so a run that is cut off leaves them due as well; where that
cannot be recorded, the volume is not written. While `restore` or `recover-snapshot` take
entries from the mirror into this journal, a running workplace is stopped for that time.

While a step is due, or the journal cannot be used, `start` does not create
`papaia-work-bff` and `work-web`, reports the workplace as not started and exits 3; the rest
of the core starts. Causes: a replay that failed, a backup target that is not mounted, a
journal file that is gone although `epoch` records entries (restore it from the mirror or
the local copy, or record the loss with `papaia-ctl stop --profiles=lifecycle,work` and then
`papaia-ctl erasure-journal accept-loss --module=papaia-work --confirm`), and a `lifecycle`
profile switched off while a step is due. `person export` and `person erase` report the
workplace as failed in that state.

The core start gate counts the entries of this journal in `epoch` and never waits for them.
After a returned VM or volume snapshot the workplace answers 503 while its database is behind
the journal; `papaia-ctl recover-snapshot` applies it.

A `rollback` to a release without this journal brings back what was deleted or erased there
since the restore point; `rollback` says so before it asks for the confirmation.

### The journal of the search server

The search server (profile `rag`) holds each person's own documents in the collection
`personal-<SHA-256 of sub>`. `person erase` removes it with the grants that name the person
and writes an `erase_subject` entry into `erasure-journal/knowledge-base.jsonl`, the person
as `subject_ref` only. No service writes or applies this journal: the search server has no
erasure code, and `papaia-lifecycle` does not reach Qdrant. `papaia-ctl` does both
([ADR 0058](adr/0058-apply-the-erasure-journal-of-the-search-server-from-the-host.md)). It is
kept when the profiles `rag` and `lifecycle` are on, `PAPAIA_BACKUP_DIR` is set, the
installation runs on one host and the pinned qdrant-mcp-rbac is 0.7.0 or newer.

`restore`, `rollback` and `recover-snapshot` leave `erasure-replay` of `knowledge-base` due:
every restore that writes `qdrant-storage`, whole or with `--only`, records it before it
writes the volume. The volume is written only while the search server and `qdrant` are down:
with `--no-restart` the restore stops them itself. `start` then stops `qdrant-mcp` and `qdrant-mcp-tls`, brings up `qdrant`
alone and runs a script in a one-off container of the search server (standard library,
Qdrant's api-key stays in the environment of the container):

1. it names the subjects Qdrant holds data of (`user:` grants, `owner_sub` of each personal
   collection),
2. the host, which alone holds the key of the journal, keeps those whose `subject_ref` the
   journal names,
3. for each of them it removes the documents added up to the time of the entry, also one
   without a time. A document added later stays. Where none stays, the collection, its entry
   in the meta collection and the grants that name the person go. A grant carries no time, so
   one given after the erasure to a person with no newer document goes too.

Personal collections that hold no document and that no grant names are removed as well:
nothing in them says whose they were, and the first document creates one again. The subjects
pass between host and container on standard input and output only; no message or audit row
names them. Docker keeps the output of a one-off container in its log until the container is
removed, which `--rm` does at its end; after a run that was killed, remove a left-over
`qdrant-mcp` run container. The counts are in the audit row of the step.

While the step is due, or the journal cannot be used, `start` does not create `qdrant-mcp`
and `qdrant-mcp-tls`, reports the search server as not started and exits 3; the rest of the
core starts. A lost journal is restored from the mirror or the local copy, or the loss is
recorded with `papaia-ctl stop --profiles=lifecycle,rag` and then `papaia-ctl
erasure-journal accept-loss --module=knowledge-base --confirm`. The core start gate counts
the entries in `epoch` and never waits for them.

The journal holds what `person erase` removed. An erasure a collection administrator ran
with the server's tool `erase_personal_data` is not in it, and neither is one run before the
journal was kept: after restoring a point from before such an erasure, run `person erase`.
After a returned VM or volume snapshot, `papaia-ctl recover-snapshot` applies the journal.

## Core start gate

A VM or volume snapshot rolls back the service's own volume (state, local copy of the
journal), not the backup target. After every start the service therefore keeps the edge
closed until its own state is not older than the erasure journal (sicherheit §4.9 (2a)).

**The lease.** The service alone writes `startgate.json` (`papaia.startgate/1`) to the
volume `papaia-security-state`: `{state, generation, hosts, issued_at, expires_at, code,
correlation_id}`. It writes `closed` first at every start, renews the lease every 30 s
(valid 90 s) and compares every 60 s. `hosts` names the public hosts held closed while
the state is `open` (a module whose replay failed). The check service
`papaia-startgate-check` (same image, `lifecycle.py gate-check`, proxy network only, the
volume read-only, no secret, no port) answers the edge: `GET /check` 204 or 401 for the
gate key in `X-Papaia-Gate-Service`, `GET /maintenance` the maintenance page (503,
`Retry-After: 60`, no caching) with the contact point and the correlation id. A lease
that is missing, unreadable, `closed` or expired, and a check service that does not
answer, show the maintenance page.

**A restore sets the state back.** `papaia-ctl restore` replaces Keycloak's database but
not the service's volume, whose state counts every entry as applied. When a restore writes
that database (the whole point, or `--only` with its volume or module), `papaia-ctl`
therefore changes `startgate-state.json` before the platform opens again: `applied.identity`
goes back to the last entry the restore point holds (the authenticated `erasure_journal`
record of its manifest), the journals `core-chat` and `model-gateway` are due from their
beginning, and `pending_core` is set. Nothing else in the volume changes. The gate then
replays as after a snapshot: deactivations, deletions, removed roles and groups and
credential resets since the point are applied to Keycloak again, and every account is logged
out. Without a record to rely on (a point made before 1.14.0, or a journal that no longer
matches it) the state goes back to 0: the whole journal `identity` is replayed, which also
deactivates accounts whose password or role changed at any time.

The change is kept as `startgate-rewind.pending` in the configuration directory until it is
written, so a restore that stopped on the way is made up by the next `start`. With
`--no-restart` a running service is left alone and the next `start` sets the state back;
run `papaia-ctl stop` first, so that Keycloak reads the restored database. When the state
cannot be written the service stays stopped and the edge closed.

In a distributed installation state and journal lie on the node of Keycloak; the controller
reads and writes them through the verb `startgate-state` of the node shell and does the rest as
on one host ([distributed](./distributed.md#backups)). Its restore points do not record what
the journal held, so the time of the backup decides instead of a position: of `identity` every
deleted account and removed group, and every entry since a day before the backup began, is
applied again. The positions in the journals stay, so nothing of chat or gateway is replayed.

**Chat or gateway data alone is not restored over an erasure.** The journals `core-chat` and
`model-gateway` are applied again only together with Keycloak's database, whose accounts name
the people in them. A restore that replaces the volume `librechat-mongodb` or
`litellm-postgresql` without that database is therefore refused, before anything is touched,
while the journal of the store records an erasure after the restore point. The request log
of agentgateway (`agentgateway-postgresql`) names a person only by a pseudonym of the chat
account id: it needs Keycloak's database and, while the profile `librechat` is on, the
chat's (`librechat-mongodb`), or it is refused the same way (journal `model-gateway`). It is also refused
when that journal cannot be read or, with the profile `lifecycle`, its folder at the backup
target is missing. Add Keycloak's database to `--only`, or restore the whole point. When the
database is selected but not written, the chat and gateway data are not written either.
Without the profile `lifecycle` no journal is applied again: a selection with such a volume is
then refused with the database as well, and a restore of a whole point goes through and warns.
Revoked model keys do not count: every `start` deletes them again
([model gateway](./model-gateway.md#revocation-and-the-erasure-journal)).

**The hold after a restore.** When `papaia-ctl person verify-erasures` finds data of erased
persons back after `restore`, `rollback` or `recover-snapshot`
([person-requests.md](person-requests.md#erasure-check-after-a-restore)), it writes
`startgate-hold.json` (`papaia.startgate-hold/1`: `{reason, findings, correlation_id, at}`,
0600) to the service's key volume through `docker exec … lifecycle.py startgate-hold`
(one JSON object on stdin), and looks at Keycloak again for two minutes: when the replay
erased the accounts meanwhile, the check lifts the hold itself. While the file is there, a lease that would be `open` is
`closed` with the code `BLOCKED`; a file that cannot be read holds as well. The hold is a
file of its own, so `startgate-state.json` keeps its format and stays readable for an
older image. The health report carries it as `startgate.hold` (counts only) and `doctor
startgate` fails with `CORE-STARTGATE-ERASURE-HOLD`. A clean run of the check or `person
verify-erasures --ack --reason=<text>` removes the file; the edge opens at the next lease
(within 30 s).

**The edge.** `papaia-ctl npm-provision` (also run by `start`) adds a managed block to
the proxy's `server_proxy.conf`, which every proxy host includes, while the `lifecycle`
profile is on: `auth_request` to the check service for every request, the host name
mapped to a gate key (`identity` for the sign-in, `core-chat`, `model-gateway`, an
add-on's module name, `admin` for the proxy's administration host, which the gate never
closes, `core` for every other host), and the maintenance page for 401 and 5xx. An
add-on's app host `*.<app domain>` is mapped with a regular expression that matches one
label in front of the app domain and nothing else; these rules come before the exact host
names, so a host that is named exactly keeps its own key even below the app domain. The
contact point comes from the brand overlay (`contact.name`, `contact.phone`). Lines the
operator wrote below the managed blocks are kept. Without the profile the block is
removed.

**The administration path while closed.** The proxy admin host signs in through its
login sidecar at the identity provider. So that administrators can sign in while the
gate is closed (for example to confirm an override), the block also hands the original
request URI (`X-Papaia-Gate-Uri: $request_uri`) to the check service. On the identity
provider's host (key `identity`) the check service lets exactly these requests pass
a closed gate:

- `/realms/papaia/protocol/openid-connect/auth` and
  `/realms/papaia/login-actions/authenticate`, `required-action`, `restart`, each with
  exactly one `client_id=oauth2-proxy` (the client of the login sidecar),
- `/resources/...` (the sign-in page's static files, no query).

The path is matched raw: an encoded character, a dot segment or an empty segment is
refused. Token, account and admin endpoints, other realms and other clients stay
closed, and so does every other public host. The sidecar redeems the code inside the
platform network. A sign-in there records the `LOGIN` event the override needs; the
person then lands on the proxy admin UI (`npm-admin` group) or on the maintenance page.

**The comparison.** `$PAPAIA_BACKUP_DIR/erasure-journal/epoch` (`papaia.erasure-epoch/1`,
written by this service, read by the modules) holds the installation's generation and
the last `seq` per journal. The service keeps the generation and the seqs it confirmed
in `startgate-state.json` in its own volume (0600). The state is behind when the epoch's
generation is higher, a journal's seq is higher than the confirmed one, or an entry of
`identity` at the target is missing in the local copy. The comparison runs before the
journal is flushed. A new installation records `{generation: 0}`; a missing `epoch` with
an existing state is written again from the state. A target that cannot be read
(missing folder, unreadable or malformed `epoch` or journal) is `unverified`: closed,
audited as `state_epoch_unverified`, mailed once, compared again every minute.

**The replay** (audited as `state_epoch_behind`, then `lifecycle.startgate_replay` per
step with `detail.kind`):

| Journal entry | In Keycloak |
|---|---|
| `account_disable` | account disabled, revoked |
| `account_delete` | account deleted |
| `role_revoke` `group:<id>` | group membership removed, revoked |
| `role_revoke` `realm-roles`, `client-roles:<id>` | account disabled (reason `role_replay`): the journal does not name the role |
| `credential_reset` | account disabled (reason `credential_replay`): the administration sets new credentials and activates it |
| `session_revoke` | covered by the logout below |

Then every member of `papaia-persons` is logged out and its consents at the holder
clients (`flow-engine`, `assist-gate`, `papaia-messenger-gate`) are removed, and `global_since` is set to now.
papaia-replay deletes in chat and model gateway (`chat_sessions_reset`, `erase_subject`
for entries of `core-chat` and `model-gateway`, `key_revoke`); every module whose seq is
higher gets `POST /internal/lifecycle` `erasure-replay` (its answer must report the
seq) and then `post-restore`. While a part of the core has failed, every comparison tries
again. Entries of `identity` after the position in the gate's state are applied again each
time: after a rolled-back snapshot all that were recorded since; after a distributed restore
that position stays, so its entries are applied once. The logout of every account and the jobs
repeat while a journal of the core is ahead of the gate's state. Once the core is done, only
the modules that failed are repeated. The next comparison starts 60 s after the one before it
ended. The generation rises to max(own, epoch) + 1; the own state is saved before `epoch`.
Accounts disabled by the replay leave the lists of `doctor startgate` once the administration
activates them.

**After a restore into an empty volume** (`restore --restart-clean`, `rollback`, a lost host)
the service has no state of its own, and the whole journal `identity` would be its backlog,
with every account deactivated whose password ever changed. A backup therefore records what
`identity` holds before it reads a volume (`erasure_journal` in `manifest.yaml`: the last
`seq`, a SHA-256 over the entries up to it, and an HMAC under `security/erasure-hmac` over
both, the id of the point and the checksum of Keycloak's database archive). Before the stack starts, `restore` writes the state into the
empty volume: the generation of `epoch`, the copy of the journal, and as backlog every later
entry plus, of the recorded ones, `account_delete` and `role_revoke`
`group:<id>`. The gate then replays as above; nothing of chat or model gateway counts as
applied, and an add-on's journal only when `restore` itself replays it before the add-on
starts. Without the record (points of releases before 1.14.0), with a record that does not
match, or with a damaged journal or `epoch`, the volume stays empty and the whole journal is
replayed. `papaia-ctl` writes one audit row `startgate_seed` with the two counts. A rollback to
1.13.0 runs the code of 1.13.0 and replays the whole journal
([what to do](de/wiederherstellung.md#konten-nach-dem-rückweg-freigeben)).

**Failures.** A failed step in Keycloak, chat or model gateway keeps the edge closed
(`replay_failed`, `CORE-STARTGATE-REPLAY-FAILED`); a failed module keeps only its own
host closed. papaia-replay and the module endpoints are reached over mTLS with the
options `--replay-url`, `--modules-file` (`{"modules": {name: "https://host:port"}}`),
`--pki-ca`, `--client-cert` and `--client-key` of `lifecycle.py run`. Compose sets
`--replay-url=https://papaia-replay:8443` and the client certificate of the platform PKI
(`pki/core/papaia-lifecycle`, mounted read-only); papaia-replay is its own service on
`papaia-replay-net`, which the two share alone ([replay.md](replay.md)). This version does
not set `--modules-file`: a backlog in a module keeps that module's host closed until it
is configured. `startgate open --unverified` does not open a failed replay: its backlog is
still due, and the next comparison would replay it again. For jobs that cannot run in this
installation see [below](#jobs-that-cannot-run-in-this-installation).

**Override.** `papaia-ctl startgate open --unverified --reason=TEXT --requested-by=SUB
--confirmed-by=SUB` opens a gate held closed by `unverified` (an unreachable backup
target) only; it is refused for every other state, and in a distributed installation. Both accounts hold `papaia-admin`
and are enabled; the confirming one signed in within the last 300 s (a `LOGIN` user
event, for example by signing in at the proxy admin host, see above). One person is enough only with the four-eyes rule off
and never in the profile `kritis`. papaia-ctl writes `startgate.startgate_override`
(`allowed` or `denied` with the reason); the service writes
`lifecycle.startgate_override` with `{requested_by, confirmed_by, reason,
single_person}` and mails the operations address. The override ends at the next
comparison that finds the target without backlog, or one that finds a backlog (which is
then replayed). An identity entry about one of the two persons after the override is
audited as `lifecycle.startgate_override_revoked_actor` and mailed; `doctor startgate`
fails until an administrator acknowledges the review:
`papaia-ctl startgate acknowledge --reason=TEXT --by=SUB`. `by` holds `papaia-admin`,
is enabled, signed in within the last 300 s and is not one of the locked persons.
papaia-ctl writes `startgate.startgate_override_acknowledged` (the object is the person),
the service `lifecycle.startgate_override_acknowledged` with `{by, reason, actors}`. A new override
watches its own two persons; an earlier alarm stays until it is acknowledged.
`papaia-ctl` writes its requests into the gate state from another process; the service
keeps them when it saves a state it loaded before a comparison.

**Mail.** The warnings go to the operations address only where the service has a mail
relay (`--mail-relay`, `--alert-to`, `--alert-from`; today set with the federation);
otherwise they are `ALERT` lines in the service's log. `papaia-ctl doctor startgate`
shows every state with its id (`CORE-STARTGATE-CHECK`, `-BEHIND`, `-UNVERIFIED`,
`-REPLAY-FAILED`, `-OVERRIDE`, `-CREDENTIAL-REPLAY`, `-ROLE-REPLAY`,
`-OVERRIDE-REVOKED-ACTOR`, `-UNREPLAYED`, `-UNREPLAYED-UNREADABLE`). In a distributed
installation where `papaia-lifecycle` runs on another node, `doctor` on the controller shows
that node's result.

**After the gate: `recover-snapshot`.** The gate replays the core's own journals; the
add-ons' data and the realm-wide not-before are left to `papaia-ctl recover-snapshot`
(README), which an operator runs after a returned VM or volume snapshot. It records the
generation of `epoch` it found in `$PAPAIA_CONFIG_DIR/state/state-epoch.json`
(`papaia.state-epoch-confirmed/1`); `restore` does the same, and where it makes the gate
replay (the state set back, or an empty volume) it records the generation that replay
reaches. `doctor state_epoch` warns while
the gate has raised the generation beyond that value, so a replay of the gate after a
snapshot is visible until `recover-snapshot` ran. The command does not raise the
generation itself: a raise would make the gate compare and replay again on its next start.

**Deviations.** papaia.audit/1 1.4.0 has no events `startgate_override`,
`startgate_override_revoked_actor`, `startgate_override_acknowledged` and
`startgate_override_settled`; they are written as event `operation` with those
operations. The realm-wide not-before is not used: the logout per account and the
consent removal reach the same sessions with the service's narrow permission.

### Jobs that cannot run in this installation

In a distributed installation `papaia-replay` may have no way to the chat database or the
model gateway ([replay.md](replay.md#distributed-installations)). The jobs for them fail at
every comparison, so the gate stays closed however often they are repeated. After checking
by hand, two administrators can open it without these jobs. Nothing is deleted by that, and
no login moves to another node. Where this applies, `restore` says so before its confirmation.

```sh
# on the controller: lists the open jobs, what to check and how, and a code; changes nothing
papaia-ctl startgate open --unreplayed

# opens the gate without exactly those jobs
papaia-ctl startgate open --unreplayed --checked=CODE --reason=TEXT \
  --requested-by=SUB --confirmed-by=SUB

# records that the checks by hand were done
papaia-ctl startgate acknowledge --unreplayed --reason=TEXT --by=SUB
```

The second command is refused:

- where every backend is in reach, which is always so on one host;
- while a comparison is running, while a job is open that can run in this installation, or
  while the replay in Keycloak has failed: a failure that a repeat can solve is repeated;
- when the open jobs are no longer those the code was made for, or `papaia-lifecycle` was
  restarted since: the code holds for one start of the service, so a code from before a
  restart, a restore or a rolled-back snapshot is not taken;
- unless the two persons are different, both hold `papaia-admin`, are enabled and signed in
  within the last 300 s. The four-eyes setting does not change that. The sign-in shows that
  the account is in use at that moment; that the person agrees rests on the two working
  together, as for `startgate open --unverified`.

Which jobs cannot run is decided from the placement alone, never from a failure.
`papaia-lifecycle` then repeats the comparison once. Listed jobs that still fail are recorded
as not replayed, in `startgate-unreplayed.json` in its volume, and the gate opens; when all
of them succeed, it opens and nothing is taken over. If anything else of the core fails, it
stays closed and nothing is taken over. A module that fails keeps only its own address
closed, as always, and the jobs are still taken over. The request is used up in either
case; a restart drops it, and so does a service that could not take it up within
300 s. A comparison that takes long is waited for, so that the audit trail says what became
of the request. A later backlog closes the gate again and needs a new confirmation. The two
persons are watched like those of an override (`CORE-STARTGATE-OVERRIDE-REVOKED-ACTOR`,
`startgate acknowledge`).

**Which administrators.** While the gate is `replay_failed`, a comparison can log every
account out again (see above). After a rolled-back snapshot it also applies the journal
`identity` since the snapshot again each time: an account that was deactivated, got a new
credential or lost a role or group since then is changed again at every comparison, an
administrator's account too. After a distributed restore these changes are applied once.
Choose two administrators without such an entry. `doctor startgate` names the accounts
deactivated for a changed credential or an unnamed role, not those deactivated by an
`account_disable` entry and not those that lost a group. A sign-in at the proxy admin host
still counts after the logout. After a rolled-back snapshot, enabling an account while the
gate is closed does not last: enable the accounts once the gate is open. After a distributed
restore an administrator can be enabled again before the gate is opened. Give new
credentials where theirs were changed (German guide, commands:
[Konten nach dem Rückweg freigeben](de/wiederherstellung.md#konten-nach-dem-rückweg-freigeben)).
If no administrator is without such an entry, give `papaia-admin` to an account that has
none, in Keycloak with the administrator of the realm `master`.

`doctor startgate` warns (`CORE-STARTGATE-UNREPLAYED`) until `acknowledge --unreplayed`, by
one person with `papaia-admin` signed in within the last 300 s. A record that cannot be read
is reported as a failure, and nothing is taken over while it is like that.

Audit: papaia-ctl writes `startgate.startgate_override` (with the number of jobs),
`startgate.startgate_override_requested_by` and `…_confirmed_by` (the object is the person),
`startgate.startgate_override_not_replayed` per job (`denied`, `not_replayed`) and
`startgate.startgate_override_settled`. The service writes `lifecycle.startgate_override`
with `{requested_by, confirmed_by, reason, single_person, not_replayed}`, one
`lifecycle.startgate_replay` row per job (`denied`, `not_replayed`) and
`lifecycle.startgate_override_settled`, and mails the operations address.

The commands reach the node of `papaia-lifecycle` through its node shell, where the persons
are checked. The image of `papaia-lifecycle` has to know the request: an older one refuses it
and the gate stays closed.

## Name index and tombstones

For `papaia-ctl person find` (see [person-requests.md](person-requests.md#find-a-person))
the service keeps, in its state file, an index of the persons it sees: for every member of
`papaia-persons` the HMAC-SHA256 of `erasure-hmac` over the user name and over the mail
address (NFKC, outer blanks removed, case folded), whether the account is enabled, and the
day of the last sign-in. It is filled by every hourly reconciliation and by account update
and sign-in events. When an account is deleted (event, or a member of the last round that
answers `404`), its two HMACs move to the tombstones with the day of the deletion; a member
that left the group (`403`) leaves the index. Neither list holds a clear name or address.

```sh
docker exec <papaia-lifecycle> python /opt/papaia-lifecycle/lifecycle.py find \
    --key-dir=/var/lib/papaia-lifecycle --name-ref=<hmac> | --mail-ref=<hmac>
```

answers `{"persons": [...]}` with `sub`, `status` and days for at most 20 matches;
`papaia-ctl person find` computes the HMAC on the host and calls it.

**Name lock.** An account in the index whose name or mail HMAC is the one of a tombstone is
disabled once (`PUT enabled: false`, audit row `lifecycle.account_name_locked`, an `ALERT`
line). An administrator who enables it again is not overruled.

## The revocation list

Written to the volume `papaia-security-state`, which the core services mount read-only,
and a second time to the volume `<project>-revocations` (`papaia-revocations` in the
compose file) for the servers of add-ons (below). Both hold the same three files:

| File | Content |
|---|---|
| `revocations.json` | `{seq, issued_at, global_since?, entries: [{sub, since, reason}]}`, times in seconds since the epoch, compact JSON with sorted keys |
| `revocations.json.sig` | Ed25519 signature (64 raw bytes) over the exact bytes of `revocations.json` |
| `revocations.pub.pem` | the public key (SubjectPublicKeyInfo, PEM) |

A module refuses a token with `identity_revoked` when its `iat` is before `global_since`,
or before `since` of a listed `sub`. `reason` is `account_disabled` or `account_deleted`.
The list is issued again every 15 s, also without a change, with a new `seq` and
`issued_at`; `revocations_age_seconds` = now − `issued_at` tells a module how fresh it
is. The list is written first, then the signature: a reader that finds a pair that does
not verify keeps its previous list and reads again. Entries older than 366 days are
dropped (no delegation lives longer than 365 days, so no token can be older).

`global_since` invalidates every token issued before it, for everyone. It only moves
forward, so a time more than 300 s in the future is refused:

```sh
docker compose exec papaia-lifecycle python3 -I /opt/papaia-lifecycle/lifecycle.py \
  global-since --key-dir=/var/lib/papaia-lifecycle --state-dir=/var/lib/papaia-security-state
```

(`--at <seconds>` sets a given time; without it, now.) The command only records the
value; the running service publishes it within a second and writes the audit rows
(`lifecycle.global_since`, `lifecycle.revocation_list`) to its own log. The command waits
up to 20 s for the published list and says when it has not appeared yet.

### Servers of add-ons

An add-on names the services of its compose file that run the check chain of papaia-kit
(`requires.addon_api: [27]`):

```yaml
revocations: [paperless-mcp]       # 1 to 8 services
```

While the profile `lifecycle` is on and the add-on is active, the core renders
`overrides/addons/docker-compose.<add-on>-revocations.override.yml`: it mounts the volume
`<project>-revocations` read-only at `/var/lib/papaia-security-state` into these services
and sets `PAPAIA_REVOCATIONS_DIR` to that path. `addon start` includes the file; without
the profile or after the add-on was removed the next render takes it away. Each write and
each removal is one audit row (`revocations.override.write` / `.delete`). The volume exists
once `papaia-lifecycle` has been brought up: after switching the profile on, run
`papaia-ctl start` before `addon start`.

The mount alone checks nothing: the server has to read the list from that folder, verify
the signature and refuse listed tokens, and it must treat an empty folder (the lifecycle
service has not published yet) like a missing list.

Only the core mounts the two volumes. An add-on whose compose file mounts one itself, uses
the volume key `papaia-revocations`, or
names a service under `revocations:` that the file does not have, is refused, also with
`--force`. The volume holds no key, and backups leave it out. An add-on that declares
`revocations:` can only be placed on the node of `papaia-lifecycle`: a volume does not
reach another node.

The refusal reads the compose file as it is written. A volume that Compose only resolves
from a variable (`name: ${LIST_VOLUME}`), an `extends` or an `include` is not in that text,
so `doctor lifecycle` also reads the mounts of the running containers (one `docker inspect`):
`fail` for any container but `papaia-lifecycle` and its init that can write
`<project>-revocations` or `<project>_papaia-security-state`; `warn` for a service that reads
one without a claim to it, and for a declared service that runs without the list (the
container was made before the override; `papaia-ctl addon start <add-on>` makes it again).
`doctor revocations_age` probes the servers of add-ons like the core modules: it asks every
running entry of the catalog, and an add-on's entry is one of them.

The compatibility check warns for an add-on that has an entry of kind `mcp` or `rest`
accepting persons (`identity: [person, ...]`) and declares no `revocations:`: the server
behind it runs the check chain without the list. It is a line under the add-on in the table
of `papaia-ctl addon check`, which `papaia-ctl start` and `upgrade` run first, and on stderr
of `addon install`, `addon start` and `addon upgrade`. It stays until the add-on names its
services under `revocations:`. It is a warning only: nothing is refused and nothing waits for
it. A setting does not clear it; it ends with the release of the add-on that declares the key
(ask the maintainer of the add-on). Until then that server accepts the token of a deactivated
person until the token expires.

The signing key is made on the first start in the volume `papaia-lifecycle-key`, which
`papaia-ctl backup` leaves out, so an old key from a backup can never sign lists again. On a
new host and after `restore --restart-clean` the service makes a new key, and modules that
keep a copy of the public key must take the new one; a restore without that flag keeps the
volume and the key.

The revocation list does not cover what a restore point brings back from before it: the
realm's sessions and the consents behind delegations. `restore` runs `papaia-ctl
post-restore` for that (realm "not before", consents of `flow-engine`, `assist-gate` and
`papaia-messenger-gate`); see
the README.

## Health

The container's health check runs `lifecycle.py health`, which prints for example

```json
{"disabled_with_consent": 0, "gap_revoke_age_seconds": null, "journal_pending": 0,
 "journal_target": "ok", "last_poll_age_seconds": 4, "last_reconcile_age_seconds": 1210,
 "parked_revocations": 0, "revocations_age_seconds": 3, "seq": 812,
 "skipped_revocations": 0, "status": "ok"}
```

and fails (`warn` above 60 s, `fail` above 300 s) when the list is old, does not verify,
or Keycloak has not been read for that long; it warns while an event is parked or a
journal entry is not at the backup target yet (`journal_target`: `ok`, `unreachable`,
`corrupt`), and fails while the local copy of the journal is damaged. It also
fails when the last reconciliation is older than 2 h (none yet: 2 h after the first
start, `last_reconcile_age_seconds` is then `null`) or a deactivated account still
holds a consent after a round (`disabled_with_consent`). `gap_revoke_age_seconds` is the
time since the last gap revoke and does not change the container's health. A restart
does not reset `last_poll_age_seconds`: a poll that keeps failing stays visible.

The report also holds `startgate` (status, lease, failed parts, accounts disabled by the
replay, an override in effect, correlation id); a closed gate does not change the
container's health.

`papaia-ctl doctor lifecycle` runs that command in the container and reports:

| Result | When |
|---|---|
| `fail` | the last reconciliation is older than 2 h or none has run, a deactivated account still holds a consent, the list is old, missing or does not verify, the service does not run |
| `warn` | a gap revoke in the last 7 days, a parked event, an account outside the group that was not revoked |
| `skip` | the profile is off, or the service runs on another node |

## The service account `svc-papaia-lifecycle`

While the profile is active, `papaia-ctl realm sync` (also run by every `start`) keeps:

| Object | Setting |
|---|---|
| Client `svc-papaia-lifecycle` | `client_credentials` with `private_key_jwt` (ES256) only; no sign-in flow, no password grant, no token exchange, `fullScopeAllowed: false`. The private key is `$PAPAIA_CONFIG_DIR/security/service-accounts/svc-papaia-lifecycle/private-key.pem` (made by `setup`/`start` before the container starts; mounted read-only). Next to it `persons-group`: the id of `papaia-persons` for the reconciliation |
| Its service-account user | `realm-management` `view-events` only (reading admin and user events), also in the client's token scope; no other role, no group, no `manage-users` |
| Group `papaia-persons` | a default group; every account except service accounts is a member |
| Admin permissions | switched on for the realm (`adminPermissionsEnabled`); one permission on resource type Groups, scopes `view-members` and `manage-members`, for `papaia-persons`, granted to the client alone |
| Admin events | stored (`adminEventsEnabled`), without representations, kept 7 days (realm attribute `adminEventsExpiration` = 604800; a retention the operator set is kept, none or 0 is replaced). They name actor, address and resource path; the lasting record is papaia-audit |
| User events | stored (`eventsEnabled`) at least for `UPDATE_PASSWORD`, `REMOVE_CREDENTIAL`, `LOGOUT` and `LOGIN` (the alert on the emergency account); types already stored stay. Without a retention set, kept 180 days (`eventsExpiration`). Keycloak has one retention for all user events of a realm, and the sign-ins of service accounts (`CLIENT_LOGIN`, the last use of a service account) are kept that long, two rotation intervals, so the person events share it. They name account, client, address and session; the service reads type, account, time and the id of a removed credential only and needs them only until its next poll plus an outage buffer. If the evaluation of service sign-ins allows it, set a shorter `eventsExpiration`; a retention the operator set is kept. Record the retention in the records of processing |

**Purpose.** Account lifecycle, revocation, and information and erasure in a confirmed
request (`papaia.purpose` of the client). For `papaia-ctl person run`
([person-requests.md](person-requests.md#the-core-services)) the host calls the service's
command `person` through `docker exec`, one JSON object `{operation, sub}` on stdin:
`export` (account, groups, realm roles, linked upstream identities, consents, stored
sign-in events of the person; never credentials), `revoke` (disable, `POST /logout`,
remove every consent), `delete` (`DELETE /users/{id}`), `check` (does the account still
exist). The answer is one JSON line; the host writes one audit row per call with the
request id. The deactivation and the deletion are journaled in `identity` by the running
service from their admin events, like any other; the deletion also leaves the tombstone.
These operations need no further right: no other account gets `manage-users` or the
group scopes.

That permission is the smallest set with which logout and consent removal work in
Keycloak 26.7.0. **Residual risk:** it is finer than `manage-users` by reach (members of
`papaia-persons` only; no account creation, no role mapping, no group membership changes,
nothing outside the group), not by operation. Whoever holds the private key can also
change the mail address or password of, disable or delete any member of the group and so
take over the account. Measures: the service has no function beyond its purpose above, its networks are
`papaia-lifecycle-net` (internal, shared with Keycloak alone) and `papaia-replay-net`
(internal, shared with papaia-replay alone; it reaches neither the chat database nor the
model gateway), no port, a read-only file system without capabilities, the key is
mounted read-only with mode 0600, and every write is an audit line. The group includes person accounts holding `papaia-admin`:
leaving them out would leave their delegations unrevoked. This residual risk is accepted
as named here. Two further gaps belong to it: an account outside the group is not revoked
(`skipped_revocations`, above), and the switches `adminPermissionsEnabled`,
`adminEventsEnabled` and `eventsEnabled` (with the event types) and the group stay in the
realm after the profile is switched off.

Without the profile the realm sync removes the client, its key folder and the
permission; the group and the realm switches stay. The account is not one of the
declared accounts, so `papaia-ctl service-account rotate` does not cover it yet: delete
its key folder and run `papaia-ctl start` to replace the key.

## Audit

Every logout, every consent removal, every journal entry and every change of the list's
content (not the 15 s reissue) is one `papaia.audit/1` line on the service's standard output, with one
correlation id per handled event, the service account as actor and the person's `sub`
as object. So is an account that could not be revoked (`lifecycle.revoke`, `denied`), an
event parked after repeated failures (`lifecycle.revocation_parked`, `error`,
`retries_exhausted`), a gap revoke (`lifecycle.gap_revoke`, one row for the round with
the same correlation id as its consent removals) and a new `global_since`
(`lifecycle.global_since`, written by the service also when the command set it). Tokens, assertions and Keycloak's answers are
never printed.

```sh
docker compose logs papaia-lifecycle | grep '"format": "papaia.audit/1"'
```

## Distributed installations

The service must run on Keycloak's node (it is placed together with `keycloak`).

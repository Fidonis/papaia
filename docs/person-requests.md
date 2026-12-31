# Information and erasure without an account

A person whose account is disabled or deleted cannot open the personal area any more, but
the modules still hold data under her `sub`. `papaia-ctl person export` gives her that data
as one encrypted archive; `papaia-ctl person erase` hands over the objects she owns and
erases her data in every module. Neither runs at once: each files a request with a request
id, a second person confirms it in the manager after a fresh sign-in, and only then
`papaia-ctl person run <request>` runs it on the host, as the operator. The run needs
nothing from the identity service: a deleted account works the same as a disabled one.

The steps for operators, in German, are in
[Auskunft und Löschung ohne Konto](de/betrieb/auskunft-und-loeschung.md).

## Commands

```sh
papaia-ctl person find   --name=<user name> | --email=<mail address>
papaia-ctl person export --sub=<sub> --requested-by=<sub> --confirmed-by=<sub>
papaia-ctl person erase  --sub=<sub> --now --requested-by=<sub> --confirmed-by=<sub> \
                         [--transfer-to=<sub>] [--erased-by-hand=<add-on>]...
papaia-ctl person status   <request>
papaia-ctl person run      <request>
papaia-ctl person handover <request>
papaia-ctl person sweep
papaia-ctl person verify-erasures [--json] [--since=TIME]
papaia-ctl person verify-erasures --ack --reason=<text>
```

| Command | Does | Exit |
|---|---|---|
| `find` | the `sub` of a person by user name or mail address, also of a deleted account ([below](#find-a-person)) | 0 (also when nobody is found), 2 refused |
| `export`, `erase` | files a request in `papaia-audit` and prints its id; nothing runs | 0 filed, 2 refused |
| `status` | the request's state | 0, 2 unknown request |
| `run` | runs a confirmed request | 0 done; 1 partial (`export`: the archive is written, a module is missing and `index.json` names it; `erase`: a module or a transfer failed, the others are named); 2 refused before any module ran (request not confirmed, expired or already run, input, declarations, no erasure journal) |
| `handover` | deletes the archive of an export once it is handed over | 0, 2 |
| `sweep` | deletes every archive older than 14 days (every `person` command does this first) | 0 |
| `verify-erasures` | whether what the erasure journals record as gone is back ([below](#erasure-check-after-a-restore)); reads only | 0 nothing back, 1 findings, 2 a part could not be checked |

`--sub`, `--requested-by`, `--confirmed-by` and `--transfer-to` take 1 to 255 characters of
`A-Z a-z 0-9 . _ : @ + -`, starting with a letter or digit. `--requested-by` is the person
who files the request, `--confirmed-by` the second person who confirms it. They must
differ while `approvals.four_eyes` is `on`; while it is `off`, one person may be named as
both and confirms the request alone (flagged `selbstfreigabe`). `--transfer-to` must name another person than `--sub`. `run` works on a single host
installation; in a distributed installation it stops with a message.

## Requests and confirmation

`papaia-audit` keeps the requests (`audit.person_request`, never deleted) next to the audit
trail, so the request, its confirmation and every module call share one store and one
correlation id: the request id.

| State | Label in `person status` | Next |
|---|---|---|
| `open` | offen (wartet auf Bestätigung) | confirmed or rejected in the manager within 7 days |
| `confirmed` | bestätigt (bereit für person run) | `person run` within 24 hours |
| `rejected` | abgelehnt | — |
| `running` | läuft | the run ends with `done` or `partial` |
| `done` | erledigt | — |
| `partial` | teilweise | file a new request after the failure is fixed. An add-on that is withheld ([architecture](architecture.md), "Names of the suite") is asked like any other, but an erasure ends here whatever it answered, and the account stays: bring the add-on to a release or confirm its files, then file a new request. An information request ends here when such an add-on declares no way to answer. The report names the add-on, the files and what to do. Both end here while an add-on that declares no stored personal data shows signs of holding some ([below](#output-of-a-run)); the account stays then as well |
| (open after 7 days, confirmed after 24 hours) | abgelaufen | file a new request |

1. **File.** `person export|erase` sends the request to `papaia-audit` through
   `docker exec` (the host route has no network path and no token; it accepts only
   creating, reading and running requests, never a confirmation). The event
   `person_request_created` (writer `papaia-audit/person`, `sub` = `--requested-by`,
   `object_ref` `{type: person_request, id}`) is stored in the same transaction.
2. **Confirm.** The person named by `--confirmed-by` opens the request in the manager and
   confirms or rejects it: `GET /v1/person-requests` lists the requests of the last 7 days
   that name the signed-in person (at most 200), `POST /v1/person-requests/<id>/confirm|reject` decides.
   Only `papaia-manager` reaches these routes, with the person's token (audience
   `papaia-audit`) and the realm role `papaia-confirm` or `papaia-admin`. A confirmation
   needs a sign-in of at most 5 minutes ago (`AUDIT-AUTH-FRESH`). The requesting person
   cannot confirm her own request (`403`, `AUDIT-PERSON-REQ-SELF`, a `denied` event); the
   database refuses it as well. Either of the two may reject. A request the signed-in person
   is not named in answers `404`. Events: `person_request_confirmed`,
   `person_request_rejected`.
3. **Passphrase.** Confirming an export shows the confirming person a passphrase once
   (8 groups of 5 characters, 200 bits). `papaia-audit` keeps only the scrypt key derived
   from it (salt, work factor 2^16, 32 bytes) and never the passphrase. The confirming person
   hands it to the person concerned on another way than the archive.
4. **Run.** `person run <request>` checks that the request is confirmed and not older than
   24 hours, marks it `running`, runs every module, takes the archive key once (it is
   removed as it is read) and records `done` or `partial`; each step is an `operation` row
   (`person_request.<operation>.start`, `.key`, `.finish`). A request runs once.

## The archive folder

The archive of an export is written to `<config-dir>/state/person-export/<request>.zip.age`
(folder mode 0700, file mode 0600, never over an existing file), encrypted with age to the
passphrase of the confirmation (age's scrypt recipient; `age -d` opens it with the
passphrase). A record next to it holds the time it was written. The archive leaves the host
by the operator's way of choice; after the hand-over

```sh
papaia-ctl person handover <request>
```

deletes it. Every archive is deleted 14 days after it was written: every `person` command
sweeps the folder first, and `papaia-ctl person sweep` does so alone (for a timer).
`doctor person_export` warns while an archive waits and fails for one older than 14 days.
Each deletion is one audit row (`person.export_handed_over` or `person.export_expired`).
`state/` is not part of the backup.

## Find a person

A deleted account leaves nothing in the identity service to look up its `sub`.
`papaia-lifecycle` keeps an index of the persons it sees (members of `papaia-persons`): the
HMAC-SHA256 of the installation key `erasure-hmac` over the user name and over the mail
address (Unicode NFKC, outer blanks removed, case folded), the account state and the day of
the last sign-in. When an account is deleted, its two HMACs move to the tombstones with the
day of the deletion. Neither holds a clear name or address.

`person find` hashes its input on the host the same way and asks `papaia-lifecycle`
(through `docker exec`) for matching entries. It prints at most 20 persons with `sub`,
status (`active`, `disabled`, `deleted`) and days, never a name. One audit row
(`person.find`, `detail.count`) per search; the input is not logged. It needs the lifecycle
profile.

**Name lock.** When an account appears with the user name or mail address of a deleted
account, `papaia-lifecycle` disables it once (`lifecycle.account_name_locked`, an `ALERT`
line), so a new person cannot take over the old one's data by name. An administrator who
checked the case enables the account again; the service does not disable it a second time.

## Output of a run

`person run` prints one line per row of the records of processing (every `exposes` entry with
`personal_data: true`): `included`, or `not included` with the reason. A row is never left
out. Chat, model gateway, identity provider and, with the profile `rag`, the person's own
documents in the search server are included through the core paths
([below](#the-core-services)); `papaia-lifecycle` (its tombstone stays as long as the
erasure journal), `papaia-audit` (the audit trail is kept on erasure as evidence), the
contents of uploaded chat files with their text sections in the file search, the gateway's
usage rows and the container logs of chat and gateway are listed as not included, with the
reason ([what the core paths do not reach](#the-core-services)).

**Add-ons without a declaration.** An active add-on that declares no personal data (no
`exposes` entry with `storage.personal_data: true`) cannot be asked: nothing says which
categories it would have to answer for. It is named as `not included  <add-on> (add-on)` with
the reason, in the output and in `not_connected[]` of `index.json`:

- When its manifest declares a person action (`person-export`, `person-erase`,
  `transfer-ownership`) or data in the personal area (`personal_settings.data`), the request
  ends `partial`, also when `storage` says `personal_data: false`. An erasure asks every other
  part and does not delete the account. With the `lifecycle` profile the account is disabled;
  without it the run does not touch the account. A `note` line says so, and one audit row per add-on
  (`person.export` or `person.erase`, `error_code` `not_asked`) keeps it with the request.
  `addon install` warns about such a manifest. What the add-on holds of the person has to be
  answered or erased with the means of the add-on itself; a new request asks it once an
  installed version declares its data.
- Without such a sign the request can end `done`; check whether the add-on named holds data
  of the person.

**With papaia Flow, papaia Studio, papaia Assist or papaia Data** every erasure ends `partial` and
the account stays, until a version of the add-on is installed that declares its data: the
versions of these add-ons at the time of core 1.16.2 do not. Filing the request again does not
change that. Until then:

1. Run the erasure all the same: it erases in every other part.
2. Erase the data of the person in each add-on named, with the means of that add-on. For an
   information request, get the data there and hand it over with the archive.
3. Without the `lifecycle` profile, disable the account in the identity provider by hand. Leave it
   there and do not delete it: the next request needs the `sub`.
4. File a new request that states it ([below](#erased-by-hand)). When every other step succeeds,
   it ends `done` and deletes the account (with the `lifecycle` profile).
5. After a restore of a point from before step 2, erase in the add-on again.

For an information request, or once a version that declares its data is installed, a new request
needs no statement.

### Erased by hand

```sh
papaia-ctl person erase --sub=<sub> --now --requested-by=<sub> --confirmed-by=<sub> \
    --erased-by-hand=papaia-flow --erased-by-hand=papaia-studio
```

states: **the data of this person in this add-on has been erased by hand.** papaia-ctl does not
check it. The statement lets the run delete the account, which nothing brings back, so make it
only after the erasure in the add-on, and after an earlier run has disabled the account:
otherwise the person could still add data there.

- **Which add-ons.** Only one that the request could not ask: active, without declared personal
  data and with a sign of it. Anything else is refused as the request is filed, and again before
  anything runs: an add-on that declares its data (also one that was asked and failed), one
  without a sign, one that is withheld, one that is not installed. There is no form for all
  add-ons; name each one, at most 16.
- **Who.** The statement is part of the request, so the second person confirms it with the
  erasure. The manager shows it in the row of the request. The confirmation names the add-ons it
  showed, and `papaia-audit` and its database refuse one that names others or none
  (`AUDIT-PERSON-REQ-BY-HAND`). No later step can add or change a statement.
- **What is kept.** The request holds the names (`person status` shows them). The run writes one
  audit row per add-on, `person.erased_by_hand`, with the request id as correlation id, before
  its first step; who filed and who confirmed is in the events of the same request. No free text.
- **What it does not change.** A step that failed, or another add-on without a statement, ends
  the request `partial` and keeps the account. The account is deleted by the same last step as
  always. The add-on stays `not included` and `not checked` in the output.
- **It counts once.** A later request for the same person needs its own statement. No erasure
  journal holds what was erased by hand: after a restore of an older point the start gate deletes
  the account again, but the data in the add-on is back. The output says so, and
  `person verify-erasures` names every such add-on as not checked.

It needs papaia-manager 1.15.0 or later. While the running manager is older, or the running
`papaia-audit` does not know the statement, the command refuses and files nothing. An older
manager shows no requests at all while its list holds one with a statement, and cannot confirm
it.

An add-on taken out with `addon remove` is not named, and its volumes stay: answer for it
separately until `addon uninstall` deletes them.

## The core services

Chat, model gateway, identity provider and the search server of the profile `rag` keep
personal data without a module contract. The core brings one export and one erasure path
for each; the operator never reaches into
a database. Each path runs where its service runs, through `docker exec`:

| Service | Export | Erasure | Path |
|---|---|---|---|
| Chat (`core-chat`) | the chat accounts whose OIDC id is the `sub` (name, user name, mail, provider, times), conversations, messages, file records, presets, prompts, shared links, tags, tool calls, memories, balances and transactions | all of these, plus stored keys, plugin settings, tokens and sessions, then the accounts | a `mongosh` script in the chat database container. It creates a role and a login for this one call (read only for an export, find and remove for an erasure, on the chat's collections only), signs in with it and drops both before it ends. The password is made for the call and lives only in memory and on the script's standard input |
| Model gateway (`model-gateway`) | the usage sum (`spend`) of every end user that is the `sub`, a chat account id of the person or her mail address | the end-user records of those end users | the gateway's management API inside its container: `GET /customer/info`, `POST /customer/delete`. The per-request spend-log rows and the daily sums are not reached; see "What the core paths do not reach" below |
| Request log of agentgateway (`model-gateway`, profile `agentgateway`) | the rows under a pseudonym of her `sub`, a chat account id or her mail address, with every column (metadata only) | those rows, and again after a restore ([ledger of erasures](model-gateway.md#usage-and-personal-data)) | `psql` inside the database's container; the ids of the person become pseudonyms first and are passed on its standard input ([model gateway](model-gateway.md#usage-and-personal-data)). While the profile is off and the log exists, it is listed as not included; while `librechat` is off and the chat ran beside the log at some time, the rows under chat account ids are (`agentgateway-chat-ids`, in the erasure proof `not erased model-gateway/usage_rows_of_chat_ids`), unless the ids are still known from an unfinished erasure |
| Knowledge base (`knowledge-base`, profile `rag`) | the person's own documents in the search server's collection `personal-<SHA-256 of sub>` (title, metadata, time added, the text put back together from its pieces) and the grants that name her as `user:<sub>` | that collection with its entry in the meta collection, and those grants (as `erase_personal_data` of qdrant-mcp-rbac 0.7.0 does). It reports them as erased only after the search server's store holds none of them any more, and fails otherwise | a script run with the search server's interpreter inside its container (`python -I`), which calls Qdrant directly with the api-key of that container's environment; the person is named on its standard input only. Documents of shared collections are not touched (below) |
| Identity provider (`identity`) | the account (user name, name, mail, attributes, state, creation), groups, realm roles, linked upstream identities, consents (no tokens), stored sign-in events (time, type, client, address) | the account, last | `papaia-lifecycle`'s command `person` as `svc-papaia-lifecycle`, the one account that may end sessions and delete persons; no other account gets these rights |

Stored keys, plugin settings, tokens and sessions of the chat are sign-in material, not data
about the person: they are erased, never exported. A `sub` that cannot be an id of the
identity provider has no account there.

**Order of an erasure.** First the account is disabled and its sessions and consents end
(`person.identity_revoke`); then the transfers, the modules, the chat, the gateway and the
knowledge base; the core writes the journal entries `core-chat` and `model-gateway`
(`erase_subject`, `object_ref` `person_request:<request>`, the person as `subject_ref`
only). The knowledge base has no journal source yet: its erasure is proven as `not
journaled: a restore can bring it back`, and a `note` line says that a restore of Qdrant
from before the erasure brings the documents back, so the erasure must be run again; the
account is
deleted last (`person.identity_delete`). The running `papaia-lifecycle` journals the
deactivation and the deletion in `identity` from their admin events and keeps the
tombstone. When any step before fails, the account is not deleted: it stays disabled, the
request ends `partial`, and the `sub` stays assigned for a new request. A failed transfer
stops every erasure, in the core as in the modules. A failed deactivation stops it too:
the account may still be enabled, so nothing is erased, the account is not deleted
(`failed identity/account`), and the output says so. Without the `lifecycle` profile the
core cannot reach the identity provider: the account is not disabled before the erasure,
the person could still sign in and add data while it runs, and the output says so in a
`note` line; disable the account in the identity provider and file a new request.

**Chat account ids of an unfinished erasure.** The chat's erasure removes the accounts, the
only place their ids come from, while the gateway keeps end users and request log rows under
them. So an erasure first asks the chat for ids and mail addresses alone (`lookup`, read
only), writes them to
`$PAPAIA_CONFIG_DIR/state/person-chat-ids/<SHA-256 of the sub>.json` (folder 0700, file
0600; ids and addresses in clear) and only then deletes. When they cannot be written, nothing
of the chat is deleted (`ids_not_kept`). A later request for the person reads the file: an
erasure deletes under these ids, an export finds the usage under them and names them in
`model-gateway.json` (`kept_for_an_unfinished_erasure`). The file is removed once chat and
gateway have erased and the reconciliation finds nothing of the person in either; until then
the output names it in a `note` line.

The file's mode keeps other accounts of the host out, not every service: those that mount
`state/` or the whole configuration directory and run as root (LiteLLM, model-guard) or as the
account that owns that directory (the manager) can read it.

* Was LiteLLM part of the installation when the ids were written and is the profile
  `litellm` off when the next erasure runs, that erasure erases everything else, keeps the
  account and the file and ends `partial`: LiteLLM's database still holds the records. Turn
  the profile on and file a new request. If that database was removed for good, delete the
  file named in the output first.
* Two erasures of one person can run at the same time. Each reads the file again before every
  step of chat and gateway, and removes it only when it holds no id and no address the run
  did not erase under.
* A file that cannot be read stops `person export` and `person erase` of this person before
  anything runs. Check its owner and mode, or repair it. Removing it is no repair: once it is
  gone and the chat accounts are deleted, no request finds the gateway's records under their
  ids.
* `state/` is in no backup and `restore` leaves it as it is. A restore to a point before the
  erasure brings the chat account back, and the next request finds its ids there; the start
  gate applies the journaled erasures ([replay.md](replay.md)). After the loss of the host
  the file is gone: where the restored chat database no longer holds the account, its ids are
  not known any more, and the gateway's records under them are not found by a request.

**Reconciliation (governance GV-30 for the core services).** After an erasure the core
asks chat, gateway, knowledge base and identity provider once more for anything that
still names the person: chat documents filed under her accounts, chat accounts with her
`sub` or mail address, gateway end users with her `sub`, account id or mail, points of her
own collection, the collection itself, its entry in the meta collection and grants to
`user:<sub>`, her account. The output
names the place and the number, never content (`left core-chat/chat_messages: 2`). Every
find, and every service that cannot be asked, makes the request `partial`. Every core row
without a path is named `not checked`; the reconciliation never says that nothing is left
in a place it did not ask. One audit row `person.reconcile` with the number of finds.
The realm runs fine-grained admin permissions, so it answers `403` both for an account
that is gone and for one outside `papaia-persons`. `svc-papaia-lifecycle` takes the `403`
as `gone` only when the newest stored admin event of exactly that account (events are
kept seven days) is its deletion, with no creation, import or update after it; otherwise
the identity row fails and is never counted as erased. A check more than seven days after
the deletion therefore fails instead of answering `0`.

**What the core paths do not reach.** These rows are listed as `not included`, with the
reason and the retention, in the output and in `not_connected[]` of an archive:

| Row | What names the person | Retention | Why not reached |
|---|---|---|---|
| `core:model-gateway` (`litellm-usage`) | per-request usage rows (`LiteLLM_SpendLogs.end_user`) and daily usage sums (`LiteLLM_DailyEndUserSpend`) under her chat account id; counts and cost, never content | as long as the gateway database; no retention period is set | the gateway's erase removes only the end-user record (proof MN-17); no narrower erase path for these tables is countersigned. The erasure proof says `not erased model-gateway/usage_rows` |
| `core:model-gateway` (`litellm`) | end-user record and usage rows in the database of LiteLLM, when the profile `litellm` is off and the database exists | as long as that database | LiteLLM does not run, so it cannot be asked: switch the profile on and file a new request. [Deleting the database](model-gateway.md#which-gateway-serves-the-consumers) takes the row with it |
| `core:model-gateway` (`litellm-chat-ids`) | records of LiteLLM under a chat account id, when the profile `librechat` is off: the ids are not known | as long as that database | switch the chat on and file a new request, unless an earlier erasure noted the ids |
| `core:chat` (`librechat-logs`) | the chat logs `sub`, user name and mail at sign-in, in its container log and in its log files on the volume `librechat-logs` | container log: rotated by size, 5 x 10 MiB per container, no period, removed with the container; log files: the chat's own rotation | no path for one person; retention of logs is governance GV-24 |
| `core:model-gateway` (`litellm-logs`) | the chat account id of a request, in the gateway's container log | rotated by size, 5 x 10 MiB per container, no period, removed with the container | as above |
| `core:model-gateway` (`agentgateway-logs`) | the pseudonym of a request, in the container log of agentgateway (only with the profile `agentgateway`) | rotated by size, 5 x 10 MiB per container, no period, removed with the container | as above |
| `core:rag` (`qdrant-shared`) | documents in shared collections whose grant names her user name in `acl_users` | as long as the source the ingester reads | the documents belong to their source and would be written again; they are named, not deleted, and the grant ends with the account |

**Audit.** Every call of a core path is one row with the request id as the correlation id:
`person.export` (`detail.bytes`), `person.identity_revoke` and `person.identity_delete`
(`detail.count`), one `person.erase` row per chat collection, gateway kind or part of the
knowledge base (`detail.objects`, `count`, and, where a journal entry was written, its
`kind` and `seq`), and `person.reconcile`. A failed
call is a row with `result: error` and a code (`backend_failed`, `not_running`,
`invalid_answer`, `journal_failed`, `ids_not_kept`). The `lookup` before the chat's erasure
is part of that step and has no row of its own.

**The workplace** (`work`). `papaia-work-bff` answers the person actions of the module
contract itself ([The module side](#the-module-side-contract-generation-15)). `papaia-ctl` runs them with the core's Compose
files (`docker compose run --rm -T --no-deps papaia-work-bff person-export|person-erase`), so
the workplace and its database have to run. Its part of an archive is `papaia-work.json`; its
erasure is checked and listed like the one of an add-on (module `papaia-work`, the categories
of `src/infra/work/exposes.yaml`).

**Its erasure journal** is kept from papaia-work 0.6.0 on, with the profiles `work` and
`lifecycle` on one host ([lifecycle.md](lifecycle.md#the-journal-of-the-workplace)). The
proof then names the journal entries, and `restore`, `rollback` and `recover-snapshot` apply
them again before the workplace starts. While that is due, or the journal cannot be used,
`person export` and `person erase` do not run the workplace step and report it as failed
(`replay_due`, `journal_unusable`): run `papaia-ctl start` first. A person erased while no
journal was kept is in none: after restoring a point from before that erasure, erase that
person again.

Without the journal (an older pinned version, no `lifecycle` profile, a distributed
installation) the proof says `not journaled`, and a `note` line says so as well: restoring a
restore point taken before the erasure, or going back to an earlier VM snapshot, brings the
data back, so erase that person again afterwards; `restore` warns when it brings back the
workplace database.

`person verify-erasures` does not check the workplace and says so in its result.

**Content in the gateway.** `doctor model_gateway_content` fails when the rendered gateway
configuration would keep request or response content (prompts in the spend logs, message
logging, a logging callback, a response cache, the log level `DEBUG`; for agentgateway, log
and request log settings other than those `render` writes): the usage the core exports and erases must not
hold any.

## The module side (contract generation 15)

A module takes part by declaring the reserved actions under `actions:` and
`requires.addon_api: 15`:

```yaml
actions:
  person-export: {service: migrate, args: ["person-export"]}
  person-erase: {service: migrate, args: ["person-erase"]}
  transfer-ownership: {service: migrate, args: ["transfer-ownership"]}
```

The core runs each as `docker compose run --rm -T <service> <args>` in the module's own
project, with the files and env files of `addon start` and standard input closed. Neither `addon run` nor `restore` runs these actions. The step gets:

| Variable | Value |
|---|---|
| `PAPAIA_PERSON_SUB` | the person |
| `PAPAIA_PERSON_OPERATION` | `export`, `erase` or `transfer` |
| `PAPAIA_NEW_OWNER_SUB` | the new owner (only for `transfer-ownership`) |
| `PAPAIA_CORRELATION_ID` | the id of the run; the module's own audit rows carry it |

Exit code 0 means done; any other code counts as failed. The answer is the step's standard
output; logs go to standard error and never carry content.

- **`person-export`** prints one JSON object of at most 100 MiB: the same answer the module
  gives the personal area for `data.export` (personal-area contract v2), in the shape of its
  exit export schema (`exposes[].export.exit.schema`).
- **`transfer-ownership`** hands every object the person owns to the new owner, as the
  module's `transfer_ownership` does for the manager: objects with a write action need a new
  approval by the new owner and a second person; a module refuses a new owner that is not an
  active person (exit code other than 0). It prints `{"transferred": <n>, "halted": <n>}`.
- **`person-erase`** erases the person's data, writes its erasure journal through the
  module's journal writer (`erase` or `erase_subject` entries) and prints a receipt that
  names every declared category of the module once:

  ```json
  {"categories": [
     {"id": "tasks", "state": "done", "deleted": 4},
     {"id": "time_records", "state": "kept", "until": "2028-12-31", "reason": "legal_obligation"}
   ],
   "journal": [{"id": "8a1f…", "seq": 17}]}
  ```

  `kept` means the data stays until `until` (a date): `legal_obligation` for a retention
  duty, `legal_hold` for a deletion lock, which takes precedence and is reported. Repeating
  the step must be harmless (`deleted: 0` once nothing is left).

A receipt with other fields, another set of categories, a negative count or a date that is
not a date counts as a failed module.

## What the core checks and keeps

- **Archive.** `person export` packs the answers in the format of the personal area's
  export: `index.json` (`created_at`, `installation`, `modules[]` with `module`, `title`,
  `contract_version`, `status` `ok|truncated|unavailable`, `file`, `schema`, `bytes`, and
  `not_connected[]` with the rows not included and their reason), `<module>.json` unchanged,
  `<module>.schema.json` when the schema is a file of the module, and `LIESMICH.txt`. The
  archive is built in memory and written only encrypted (see
  [The archive folder](#the-archive-folder)). Until then the module answers wait in a
  temporary run folder only the operator's account can open (mode 0700), which is removed
  when the command ends. Whoever holds the passphrase can read the archive; hand archive
  and passphrase to the person on two separate ways.
- **Transfer before erasure.** With `--transfer-to`, every module that declares
  `transfer-ownership` hands over first. If one transfer fails, nothing is erased.
- **Erasure journal.** `person erase` needs the installation key `security/erasure-hmac` and
  the journal folder `$PAPAIA_BACKUP_DIR/erasure-journal` (the lifecycle profile creates
  both); without them it refuses before any module runs, because an erasure without a journal
  entry would come back with the next restore. For every entry the receipt names, the core
  reads the module's journal at the backup target and checks module, kind and
  `subject_ref` (HMAC-SHA256 of `erasure-hmac` over the `sub`). A module that deleted data
  without naming an entry, or names an entry of another person, fails (`partial`). An entry
  that is not yet at the backup target (the module buffers it while the target is
  unreachable) is reported as pending; the module's own health check shows it until it is
  delivered.
- **Proof.** The output lists per module and category the number erased and whether the
  journal entry is at the backup target, or the date until which data is kept and why.
- **Audit.** Every module call is one `papaia.audit/1` row in the core's audit outbox
  (writer `papaia-ctl/person`): operation `person.export`, `person.transfer_ownership` (event
  `ownership_transferred`) or `person.erase`, the module's catalog entry, `object_ref`
  `{type: person, id: <sub>}`, the host account as the acting identity, the request id as
  the correlation id, `detail` with `bytes` or `count` (and the journal `kind` and `seq`), never
  content. The archive write is one more row (`person.export_archive`).

## Backups

An erasure takes effect in the restore points only when they are deleted (by the retention
of `backup --retention-period-days` or `--keep`, or by `backup-delete`). Until then the
erased data is still in the backups. The erasure journal keeps it from coming back:
`restore` and `rollback` run every module's `erasure-replay` before the module starts, so
the entries the modules wrote here are applied again (see
[Wiederherstellung](de/wiederherstellung.md)). The workplace does so only where it keeps its
journal ("The workplace" above).

## Erasure check after a restore

`papaia-ctl person verify-erasures` checks, independently of the replay, that nothing the
erasure journals record as gone is back. It only reads:

- the journals at the backup target (`$PAPAIA_BACKUP_DIR/erasure-journal/`) plus the entries
  only the mirror holds, merged as a restore merges them;
- Keycloak, through the path the admin steps use (on the host a one-shot container on the
  stack network, which lists account ids and reads no key; papaia-ctl makes the references
  in memory): an account the journal `identity` deleted that exists again, an account it
  deactivated that is enabled, a group it removed (`role_revoke` of `group:<id>`) that the
  account holds again. Persons are matched by the journal's `subject_ref` (HMAC under
  `security/erasure-hmac`), never by name or mail address;
- every active add-on that declares the reserved action `erasure-verify` (below). An add-on
  with a journal and without the action is listed as not checked.

Deletions are compared over the whole journal: a deleted account id never comes back on
purpose. Deactivations and group removals can be undone on purpose later, so they are
compared only from a point in time on: `--since=TIME` (an ISO 8601 date or time, or a
restore point id such as `2026-12-01_08-00-00`; without a zone it is local time), or the
restore point of the run after a restore. A reset of credentials and a role removal without
a group cannot be compared and are counted as such. With an external identity provider the
accounts are not compared (the output says so; it is not exit 2).

The output names counts and journal seqs, never an account id, name or mail address;
`--json` gives the same for papaia-manager. Each run writes `state/erasure-verify.json` and
one `papaia.audit/1` row `erasure_verify` with counts only. Exit 0: nothing back; 1:
findings; 2: the target, Keycloak or an add-on's check could not be read.

**After `restore`, `rollback` and `recover-snapshot`** the check runs by itself once the
stack is up, after `post-restore` and the erasure probe, and once the start gate has
replayed the journal in Keycloak. It waits for that at most 300 s, also while
`papaia-lifecycle` gives no status yet or tries a failed replay again; 15 s without a running
container of it, or 90 s in which it cannot use the journal at the backup target, end the wait.
It needs the `lifecycle` profile, which keeps the erasure journal. With findings it prints the
next step and holds the core start gate closed (papaia-lifecycle keeps `startgate-hold.json` in
its key volume; `doctor startgate` fails with `CORE-STARTGATE-ERASURE-HOLD`). Findings in
Keycloak are looked at again up to four times in the next two minutes, since the start gate may
erase the accounts only then; each result that differs is a run of its own in the audit trail.
The hold stays until

- `person verify-erasures` runs clean. Run it first; what is still back then is erased again
  (in Keycloak or with the add-on) before the next run. A run by hand checks from the point in
  time of the run that set the hold, or
- an administrator acknowledges with `--ack --reason=<text>`: one audit row
  `erasure_verify_acknowledged` with the reason.

**When the hold cannot be set** (`papaia-lifecycle` does not run, gives no answer or is too old
to know the hold), the output says that the platform could not be held closed: users may get
in. The check tries again with each further look. After that run `papaia-ctl start`, then
`person verify-erasures`, which sets the hold while something is back and removes one whose
answer was lost; until then keep users out with `papaia-ctl stop`.

The command that ran the check does not end with 0 while the platform is held, could not be
held, or the check did not finish, although its own work is done (`restore`: 3). `doctor
state_epoch` shows the last run: `fail` while it holds the gate or could not, `warn` for findings or parts not checked.

**The add-on side.** The reserved action `erasure-verify` runs as `docker compose run --rm -T`
of the declared service, standard input closed, with `PAPAIA_ERASURE_SINCE` (ISO 8601 UTC,
empty for the whole journal) and `PAPAIA_CORRELATION_ID`. It reads the add-on's own journal
and its data and changes nothing. Exit 0: nothing of an erased person is back; exit 1: data
is back, the last line of stdout may be `{"returned": <count>}`; any other exit: not checked.
`addon run` does not offer the action. It needs no contract generation: a core that does not
know it offers it as a plain action, which only reads.

## Not part of this version

- The manager page that lists and confirms requests and shows the passphrase; until it is
  there, the manager calls the routes above.
- The pseudonymous extract of the audit trail and the entries of `papaia-lifecycle`; they
  are listed as not included.
- The contents of uploaded chat files on the chat's file volume, the text sections of them
  in the database of the chat's file search (`librechat-vectordb`) and the chat's search
  index (the file records are erased); listed as not included.
- The gateway's per-request usage rows and daily usage sums under the chat account id; listed
  as not included and in the erasure proof as `not erased`, until an erase path for them is
  countersigned (proof MN-17).
- The container logs of chat and gateway and the chat's log files; listed as not included
  with their rotation (governance GV-24).
- The reconciliation over every volume, log and backup (governance GV-30 in full); the
  reconciliation after an erasure covers the core services.
- A central deletion lock in the core; modules report their own (`legal_hold`).
- A check of the workplace by `person verify-erasures`; where it keeps no erasure journal,
  an erasure there is also not applied again after a restore (see "The workplace" above).
- Distributed installations.

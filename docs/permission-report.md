# Permission report, recertification and emergency access

This page covers three operator tasks of the core: the permission report with its
recertification, the emergency account `breakglass`, and the deletion lock set by two
persons. The routes of papaia-audit behind them are described in [audit.md](audit.md).

## Permission report

```sh
papaia-ctl report permissions --by=person --format=json --token-file=- < token
papaia-ctl report permissions --by=system --format=csv  --token-file=/run/user/1000/token
```

The token is the bearer token of the person who asks, for the audience `papaia-audit`
(token exchange by `papaia-manager`, like the manager's audit page). It is read from a file
or stdin, never from the command line, and never printed. The person needs the role
`papaia-auditor`; `papaia-admin` alone is refused (`403`, exit status 3).

papaia-audit builds the report ([ADR 0025](adr/0025-build-the-permission-report-in-papaia-audit.md)):
it reads the realm with its own account (`view-users` only), records the retrieval as the
event `inventory_exported`, the refused ones too, and only then answers. papaia-ctl prints
the answer unchanged and does not sign in as the Keycloak administrator. Without
papaia-audit, or when papaia-audit cannot build the report, nothing is printed (exit
status 1). Clients, pairings, service-account owners, session limits and the
recertification period come from the inputs file the realm sync writes; the report names
when its content last changed (`inputs_written_at`; a realm sync that finds the same
inputs keeps the file and its time). After a change to these, run
`papaia-ctl realm sync` before the report.

**By person**, one row per account of the `papaia` realm (service accounts are listed under
their own account): realm roles, client roles by client, groups, the service accounts the
person owns or deputises, the stored delegations (offline sessions) by module client,
whether the person holds two of `papaia-admin`, `papaia-auditor` and `papaia-operator`
(`separation_conflict`), and whether it is the emergency account (`breakglass`).

**By system**, one row per audience (catalog entry): the clients with a confirmed exchange
right, their effects and the host accounts that asked for and confirmed it
(`security/pairings.yaml`), and the service accounts with that audience. Rights inside the
target system (Paperless users, Qdrant roles, SQL Server logins) are kept there; the row
says `im Zielsystem geführt`.

Both carry the offline-session limits of the realm and the delegation lifetime in effect.
The report holds no content, no secret and no credential. Objects and approvals inside the
modules (apps, folders, key figures) are reported by the modules themselves.

**Determinism.** Rows are sorted by key. `digest` covers one row's content and `checksum`
the content of all rows and the session limits, but not the confirmation state: two
reports of an unchanged realm have the same checksum, and a role removed from one person
changes exactly that person's row. The JSON form follows
[tools/schemas/access-report.schema.json](../tools/schemas/access-report.schema.json)
(format `papaia.access-report/1`). In the CSV form a cell that a spreadsheet would run as a
formula starts with `'`.

## Recertification

```sh
papaia-ctl report confirm --key=person:<sub> --digest=sha256:<row digest> --token-file=-
```

A person with `papaia-admin` confirms one row with the `digest` the report shows for it;
nobody confirms their own row while `approvals.four_eyes` is `on`; while it is `off`, one
may (flagged `selbstfreigabe`). papaia-audit stores the confirmation with the event
`approval_changed` (`operation` `access_report.confirmed`). Every report shows per row
`last_confirmed_at` and `confirmation_due`; a row is due when it was never confirmed, when
its last confirmation is older than `PAPAIA_RECERTIFICATION_DAYS` (optional in the root
`.env`, default 180, 30 to 730), or when its content changed since. Confirming the shares
of an app is done by its owner in the module. Exit status: 0 confirmed, 3 refused by
papaia-audit, 1 papaia-audit unavailable, 2 invalid input. A key holds letters, digits and
`. _ : @ + -` after `person:` or `system:`; a `sub` with another character cannot be
confirmed.

## Emergency account

```sh
papaia-ctl breakglass create --address=betrieb@example.org
papaia-ctl breakglass status
papaia-ctl breakglass rotate
```

`create` adds the local account `breakglass` to the `papaia` realm once:

- the password (32 characters) is shown once on the terminal and stored nowhere: not in an
  output stream, a log, an audit row or a file. Without a terminal the command refuses.
  The one exception is the test path of a pre-release core, below;
- the first sign-in sets up the second factor (`CONFIGURE_TOTP`); every later sign-in asks
  for it;
- rights: administration of Keycloak (`realm-management` `realm-admin`) and of the platform
  (`papaia-admin`), no role of a target system. A realm administrator can give any account
  any role; data rights on this account are detected in the permission report
  (`breakglass: true`), not prevented;
- the e-mail address is the operator address given with `--address`.

The account is local and works while an upstream identity provider is stopped.

**Where Keycloak publishes no host port** (the usual installation: the bundled Keycloak
behind the edge), `create`, `rotate` and `status` reach Keycloak the way `realm sync` and
`service-account rotate` do: the Keycloak step runs in a one-shot container on the stack
network, from this checkout, with the image papaia-manager runs papaia-ctl in (see
[`keycloak_admin_path`](../tools/lib/keycloak_admin_path.py); with direct port access the
command uses the published port as before). The container has no terminal, so the password
never passes through one:

- papaia-ctl generates the password on the host. `create` and `rotate` first open the
  terminal (`/dev/tty`), or the password file of the test path, and refuse before anything
  is started when there is none.
- The password goes to the container on its standard input only: not in the command line,
  the environment or `docker inspect`. The container does not print it and its output
  carries no password.
- The host shows the password on its terminal after the container ended, and only when
  Keycloak holds it. A step that failed shows no password. If the new password is in force
  but a later step failed (the record of the account or the id file for papaia-lifecycle),
  the command ends with status 2 and shows the password all the same, since nobody else
  knows it; `rotate` again records the rotation.
- The audit rows `breakglass_change` are written by the container into the same journal as
  without it, without the password. `status` needs no terminal and prints the same JSON.
- With `--test-password-file` the host writes the file before the container is started and
  removes it again unless Keycloak holds the password, exactly as above.

**Test installations of a release candidate.** An unattended end-to-end test of a release
candidate has no terminal. On a pre-release core (`VERSION` with a pre-release part, for
example `1.12.0-rc.1`) `create` and `rotate` therefore take `--test-password-file=FILE`,
limited the same way as the [test trust
anchor](adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md):

```sh
papaia-ctl breakglass create --address=betrieb@example.org --test-password-file=/path/to/new-file
papaia-ctl breakglass rotate --test-password-file=/path/to/another-new-file
```

- On a release version, or on any doubt about the version, the option is refused before
  Keycloak is called or anything is written.
- Only the command line sets it: no environment variable, configuration file or stored state.
- `FILE` must not exist and must not be a symbolic link. It is created with mode 0600 and
  receives the password and one line feed, nothing else; a command that fails removes it
  again. The account, its rights, `CONFIGURE_TOTP`, the record and the audit row
  `breakglass_change` are those of a run without the option, and a terminal that is
  attached still shows the password. The second factor is set up at the first sign-in.
- A banner on standard error opens and closes the command, and one audit row
  `test_password_file_used` records the use: command, operator, core version and the
  correlation id of the `breakglass_change` row, never the password, the file's name or its
  content. Like the rows of the test trust anchor it is appended to the host's audit journal
  `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`, before Keycloak is called, not to the outbox
  that papaia-audit reads.

Without the option every command behaves as described above: the password is shown on the
terminal only.

papaia-ctl knows the account by its id, which it records with the time of the last
rotation in `security/breakglass/account.json` of the configuration directory (folder
0700, file 0600), not by a user attribute (Keycloak 26 drops attributes its user profile
does not declare). The permission report marks this id only. An account named
`breakglass` with another id is refused by `create`, `rotate` and `status` and never
changed: rename or remove it in Keycloak. The same applies when the configuration
directory lost the record. A `create` that fails after Keycloak added the account removes
the account again; nobody has seen its password.

**Every sign-in** is one audit row `breakglass_login` written by papaia-lifecycle (profile
`lifecycle`), which reads the realm's sign-in events every 10 seconds, and an `ALERT` line
in its log. `breakglass status` shows the last sign-in and reports `rotation_due: true`
from a sign-in until the next `rotate`. `create` and `rotate` are each one audit row
`breakglass_change` without the password. Without the `lifecycle` profile no sign-in is
seen: `create`, `rotate` and `status` then print a warning and `status` reports
`monitored: false`. When the profile is switched on after the account was created, run
`papaia-ctl breakglass status` once: it writes the account's id for papaia-lifecycle.

**Custody, drill and rotation** (for the operating manual):

1. Custody with four eyes: the password and the second factor are kept apart by two
   persons; neither holds both.
2. Drill every six months: sign in with both persons, record date, persons and result,
   then rotate.
3. Rotate after every use: `papaia-ctl breakglass rotate`, then hand the new password over
   as in step 1. Until then `status` flags the account.

## Deletion lock

A deletion lock keeps every audit event of one person past retention. It is set and lifted
through papaia-audit by two different persons with the role `papaia-legal-hold`, each after
a fresh sign-in, with a reason ([audit.md](audit.md#deletion-lock)). One person alone can
neither set nor lift it while `approvals.four_eyes` is `on`; while it is `off`, the person
who asked may confirm alone (flagged `selbstfreigabe`). There is no host command for it.

`papaia-ctl realm sync` creates the realm role `papaia-legal-hold`, outside the composite
`papaia-admin`. An administrator assigns it in Keycloak to at least two persons. Their
token reaches papaia-audit with the role only through a sign-in client that lists
`papaia-legal-hold` in `visible_for_roles`. The administration (papaia-manager, MGR-007)
does that together with its views for the lock. Until then no person can reach the lock
routes.

## Ordered disclosure about a person

An ordered disclosure of the audit events about one person uses the person filter of the
audit log ([audit.md](audit.md#person-filter-reason-and-a-second-person)): one person with
`papaia-auditor` asks with the reason (the order's reference), a second one confirms after a
fresh sign-in; each read and export is an event, and the affected person sees the reads in
"Mein Bereich → Aktivität". For the data of a person inside the modules there is no product
procedure yet: the module's own export or the database of the module is the remaining way,
under the same two-person rule and with the order recorded.

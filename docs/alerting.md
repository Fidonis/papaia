# Operator alerting

A container can be healthy while the service in it no longer does its job: Paperless keeps
running while every incoming mail fails to be archived. Operator alerting runs checks that
look at the job itself, the ones the add-ons declare and the core's own, and mails the
operator when one fails (`tools/lib/checks.py`, `tools/lib/checks_timer.py`).

## Setting it up

1. The mail relay: `papaia-ctl setup --smtp` (profile `smtp`, ADR 0007). Alert mails go
   through it; the host needs no network path to a mail server of its own.
2. The address: `ALERT_MAIL_TO` in the root `.env`, one or more plain addresses separated by
   commas (`ops@example.org,it@example.org`). It can be the same as
   `PAPAIA_OPERATIONS_MAIL`.
3. The timer: `sudo papaia-ctl checks timer enable`. It writes the systemd service and timer
   `papaia-checks-<project>` to `/etc/systemd/system/` and starts the timer, which runs
   `papaia-ctl checks run` every five minutes as the owner of the configuration directory.
   `checks timer status` says whether it runs, `sudo papaia-ctl checks timer disable` stops
   and removes it. `setup` and `upgrade` print the command while `ALERT_MAIL_TO` is set and
   no timer runs; `papaia-ctl doctor alerting` warns about it.

A host without systemd (a Mac, a WSL distribution without it) runs
`papaia-ctl checks run --config-dir=<dir>` every five minutes from its own scheduler, for
example cron: `*/5 * * * * /srv/papaia/papaia/tools/papaia-ctl checks run`. `doctor alerting`
counts such runs: it is content while a run was in the last 15 minutes.

A distributed installation has no checks yet: `checks` refuses there.

## What is checked

| Check | What | Every |
| --- | --- | --- |
| `core/containers` | `doctor container_health`: a container that is unhealthy or restarting | 5 minutes |
| `core/disk` | `doctor disk_space`, and every measured path at least `ALERT_DISK_PERCENT` full (default 90) | 1 hour |
| `core/certificates` | `doctor certs`: a certificate that has expired or ends soon | 1 day |
| `core/backups` | the newest restore point in the backup catalogue (`backup.yaml` of `PAPAIA_BACKUP_DIR`) ended `partial` or `failed`; a later backup that ends `ok` ends the problem. Skipped without a backup target or a restore point | 1 hour |
| `core/key-service` | the key service of the connection registry ([connect-keys.md](connect-keys.md)), while the profile `connect-keyservice` is on: a failure when it has been sealed longer than `CONNECT_KEYSERVICE_SEALED_MINUTES` (15), does not run or answer, or a token ends within `CONNECT_KEYSERVICE_TOKEN_WARN_DAYS` (7); a token that is due is renewed by the check. A warning while it is sealed for less than that or not yet set up. Skipped while the profile is off | 5 minutes |
| `<add-on>/<id>` | what the add-on declares (below), run inside the running container of its service | as declared |

A `fail` of a doctor check is a failure, a `warn` a warning; an add-on check with
`severity: high` that fails is a failure, one with `severity: low` a warning. A check whose
service does not run is skipped: a problem known before stays as it was, so a stopped
add-on neither recovers nor fails anew. One run at a time (a lock in `state/`); a run starts
no further check after 15 minutes, the rest is due at the next run, and systemd ends a run
after 30 minutes.

The age of the last backup is not judged, because no schedule is recorded that it could be
compared with; a backup that never ran raises no alert.

## The mails

One digest mail per run, only when something changed:

- a problem that no mail has told yet;
- a problem that persists: again after `ALERT_REPEAT_HOURS` (default 24);
- a recovery, once, of a problem a mail had told.

No mail while all is well. A mail that the relay does not take is tried again at the next
run, the recovery included. The subject holds fixed words and the names of the checks only,
`papaia alert: failing paperless/mail-fetch-failures, core/disk` or
`papaia alert: recovered core/disk`. What a check printed goes into the body only: without
control and format characters, at most its last ten lines and 1 KiB. Each sent mail leaves
a row of the host's audit journal (`papaia.host-journal/1`, event `alert_mail_sent`, operation
`checks-run`, effect `check`) with the number of recipients, failing and recovered checks,
never the content or the addresses.

## Switching a check off

`ALERT_CHECKS_DISABLED` in the root `.env` lists the checks that do not run, separated by
commas: `ALERT_CHECKS_DISABLED=paperless/inbox-age,core/certificates`. They show as `off`
in `checks list` and in the results file. A name that is no check of the installation is
named in the output of `checks run`.

## Variables

| Variable | Meaning |
| --- | --- |
| `ALERT_MAIL_TO` | The addresses the alert mails go to, separated by commas. Empty (the default): results are kept, no mail is sent |
| `ALERT_REPEAT_HOURS` | Hours after which a persisting problem is mailed again: 1 to 720, default 24 |
| `ALERT_DISK_PERCENT` | `core/disk` fails when a measured path is at least this full: 50 to 99, default 90 |
| `ALERT_CHECKS_DISABLED` | Checks that do not run, as `<add-on>/<id>` or `core/<id>`, separated by commas |

A value out of range is named by `checks run` and `doctor alerting`, and the default is used.

## Commands

- `papaia-ctl checks run [--json] [--no-mail] [--all]`: runs the checks that are due (every
  one with `--all`), records the results and sends the mail. `--no-mail` sends nothing; what
  would have been sent is sent by the next run. Exit 0 once the run is recorded, whatever
  the checks found.
- `papaia-ctl checks list [--json]`: every check with its interval, severity and last
  result, and where the mails go.
- `papaia-ctl checks timer enable|disable|status`: the systemd timer above.

Run `sudo papaia-ctl checks timer disable` before a rollback to a release below 1.15, which
has no `checks` command. `papaia-ctl uninstall` removes the timer when it runs as root and
names the commands that remove it otherwise. `doctor alerting` also warns when no run has
finished for an hour although the timer is active.

## Declaring checks in an add-on

An add-on declares checks in `papaia-app.yaml` under `checks` (a core of `addon_api` 25 or
later; an older core refuses the add-on):

```yaml
checks:
  - id: mail-fetch-failures            # [a-z][a-z0-9-], at most 48, unique in the add-on
    service: paperless                 # a service of the add-on's compose file
    command: [python3, manage.py, mail_failures, --since, 24h]
    every: 1h                          # 5m to 7d
    severity: high                     # high (default): a failure; low: a warning
    timeout: 120                       # seconds, 1 to 600, default 60
```

- `command` is a list of arguments, run with `docker exec` in the running container of the
  service; there is no shell. A check exits 0 when all is well; otherwise it prints a short
  reason without personal data (it goes into a mail) and exits non-zero. A check that does
  not answer within `timeout` fails with that. Docker does not end the process inside the
  container then, so a check that can hang bounds its own run time.
- `every` takes minutes, hours or days, not a cron expression as in the first proposal of
  the feature: one timer of the host runs the checks, and an interval is all it needs to
  decide what is due. A `schedule:` field is refused with a message that names `every:`.
- 1 to 32 checks; 1 to 32 arguments of at most 512 characters each. The compatibility gate
  refuses a malformed declaration and a check on a service the compose file does not have.

## The results file

Every run writes `platform/checks.json` (mode 0644), which papaia-manager reads to show the
last result of every check. The addresses are not in it.

```json
{
  "format": "papaia.checks/1",
  "generated_at": "2026-12-13T12:00:00Z",
  "checks": [
    {
      "addon": "paperless",
      "id": "mail-fetch-failures",
      "status": "fail",
      "reason": "3 mails could not be archived",
      "last_run": "2026-12-13T12:00:00Z",
      "since": "2026-12-13T11:00:00Z",
      "severity": "high",
      "every_seconds": 3600
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `format` | `papaia.checks/1`; a reader refuses another value |
| `generated_at` | Start of the run, UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `checks[].addon` | The add-on's name, `core` for the core's checks |
| `checks[].id` | The check's id |
| `checks[].status` | `ok`, `fail`, `warn`, `skip` (its service does not run), `off` (`ALERT_CHECKS_DISABLED`) or `pending` (not run yet) |
| `checks[].reason` | What the check printed, cleaned as for the mail (at most 1 KiB, line feeds kept); empty for `ok`. Plain text: a reader escapes it |
| `checks[].last_run` | When it last ran, or `null` |
| `checks[].since` | When the current problem began, or `null` |
| `checks[].severity` | `high` or `low` |
| `checks[].every_seconds` | Its interval in seconds |

The rows are sorted by `addon` and `id`. A later version of the format adds fields only;
one that changes the meaning of a field gets a new `format`. The run's own state, with the
times of the last mails, is in `state/checks.json` (mode 0600).

## Not yet

- A webhook next to the mail: it would be a second outbound channel from the host, and a
  webhook address usually carries a secret.
- Distributed installations.
- The age of the last backup (`core/backup-age`), which needs a recorded backup schedule.

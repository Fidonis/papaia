---
adr: 0008
title: Upgrade add-ons by repointing the registration to a new directory, not by replacing files
status: Accepted
date: 2026-10-25
deciders:
  - marko-boehm
tags:
  - addon-contract
  - papaia-ctl
  - upgrade
  - rollback
supersedes: null
superseded_by: null
---

# 0008. Upgrade add-ons by repointing the registration to a new directory, not by replacing files

## Context

`papaia-ctl addon` could install, start, stop and remove an add-on but not move it to a newer
version. The documentation described an add-on upgrade as "refresh, diff `.env.example`, stop,
re-materialise, reinstall, start" and attributed it to `papaia-manager`. The manager did
less: it replaced the add-on's directory first and ran `addon install --path=<dir>` after,
which is the first place the compatibility gate runs.

- A version that failed the gate had already replaced the files at the registered path, while
  the containers kept running the old version.
- A new `CHANGE_ME` key in the new `.env.example` was seeded as the literal `CHANGE_ME`.
  Without a terminal `prompt_change_me_vars` only prints a warning, so the add-on could start
  with a placeholder.
- There was nothing to look at before the upgrade (new keys, changed components, new Keycloak
  clients) and nothing to go back with afterwards. The old files were gone, and so was the
  data the new version had migrated.
- An operator without the manager had none of it. The CLI is meant to be the single
  implementation of every verb the manager wraps.

## Decision

- **A version is a directory, and an upgrade changes which one is registered.** `addon upgrade
  <name> --path=DIR` never writes into the directory the add-on is registered at. It checks
  `DIR`, takes a restore point, adds the new keys to the configuration bundle, and repoints
  `path` and `version` in `deployment.yaml`. The entry it replaces is kept as `previous`
  (`path`, `version`, and the id of the restore point). `addon rollback <name>` is the same
  repointing in the other direction and clears `previous`, so it is exactly one step back. The
  caller keeps each version in a directory of its own, for example
  `<snapshots>/<commit>/<name>`; the CLI does not know about catalogues or commits.
- **The verb is `upgrade`, as for the core.** `papaia-ctl upgrade` already moves the installation
  to a newer release, and `papaia-ctl update` is refused because `update` means "refresh the
  package index" in the most widespread precedent (apt). `addon update` is refused the same way,
  with a hint, so one word means one thing across the CLI.
- **The directory name must stay the same.** Compose names the project after the directory
  (`-p <basename>`), so a differently named directory would leave the running project
  orphaned. `upgrade` refuses it before anything changes.
- **Nothing changes until every check has passed.** The order is: preconditions (registered,
  active, same add-on, same directory name), compatibility gate against the current core, plan,
  values for the new keys, restore point, apply. A refusal up to and including the values
  exits 2 and leaves `deployment.yaml`, the bundle and the containers as they were. A restore
  point that cannot be taken exits 3 at the same point.
- **The plan is a pure function** of the two manifests, the two `.env.example` files and the
  bundle (`lib/addon_upgrade.plan_upgrade`). `--dry-run --json` prints it, described by
  `tools/schemas/addon-upgrade.schema.json`, so a caller can show exactly what the real run will
  do. A new key is `generated`, `change_me`, `replace_secret` (a Keycloak client secret, which
  exists only after the client is imported) or `literal`. A `change_me` key without a default
  from the manifest's `env_prompts` is in `needs_input`: the upgrade does not run until it has a
  value. Values already in the bundle are sticky; an upgrade only adds keys.
- **Values reach the upgrade through a prompt or `--answers-file`, never through the command
  line.** The plan step collects them and hands them to the apply step in a private file. An
  answers file may only set keys the plan asks about, and its values are never printed.
- **The restore point is add-on scoped** (`backup --only=addon:NAME`), taken by default, and
  skipped with `--no-backup`. An add-on without volumes or data directories gets none and the
  upgrade goes on. `rollback` leaves the data alone unless `--restore-data` is given, which
  restores that restore point with `restore-scoped`; the output says which of the two happens.
- **A failed start does not roll back by itself.** If the containers cannot be recreated, the
  command exits 3 and names the rollback command, as `upgrade` leaves the decision to the
  operator. The cause can be anything, and a half-applied automatic rollback is harder to
  reason about than an explicit one.
- **`addon list [--json]` is the one view of what is installed**: path, version from the
  manifest, bundled components, the verdict `addon check` would give, and `previous` with
  whether its directory still exists. It is described by `tools/schemas/addon-list.schema.json`.

## Consequences

- **Positive**: an upgrade that is refused costs nothing. The previous version is on disk and
  its configuration is in the bundle, so a rollback does not depend on the network or on a
  catalogue. Operators and the manager use the same verbs and the same plan. Existing secrets
  are never rewritten.
- **Negative**: every version stays on disk until the caller removes it, so a caller has to
  prune its snapshots. Only one step back is recorded, and a rollback that restores data
  loses what the add-on wrote after the restore point. A data directory that an add-on keeps
  inside its own directory as a writable bind mount is not carried to the new directory; the
  catalogue's add-ons keep their data in named volumes and mount their own directory read-only.
  The `previous` restore point can be pruned by retention, which `rollback --restore-data`
  reports before it changes anything.
- **Neutral**: an upgrade in the registered directory itself (an operator who pulled a
  checkout in place) is accepted, but it records no `previous` and says so. The manifest keys
  `version` and `components` are read for display and for the delta; no gate decision depends
  on them, and `ADDON_API` does not change. `addon install --path=DIR` for a directory other
  than the registered one starts over and forgets `previous`: that entry belongs to the upgrade
  it came from.

## Amendment 1 (2026-12-16): data in the directory of a version

The text above stands, except for one statement under "Negative" that was wrong: that the
catalogue's add-ons keep their data in named volumes and mount their own directory read-only.

**Context.** Paperless mounts `${MEDIA_DIRECTORY:-./data/media}`,
`${EXPORT_DIRECTORY:-./data/export}` and `${CONSUME_DIRECTORY:-./data/consume}`. With these
defaults its documents are in the directory of the version. After an `addon upgrade` every older
document answered 404, and the files were lost as soon as someone deleted the old directory,
which a caller has to do at some point (see "Negative"). No other add-on of the catalogue has a
writable folder there.

**Decision.**

- The registration does not move while the installed version uses a folder inside its own
  directory, or one the compose file names by a relative path that the new directory resolves to
  another place. `addon upgrade` and `addon install --path=DIR` for a registered add-on refuse
  before anything changes, and `--force` does not get past it. An empty folder counts, because a
  network share or a scanner may write to it. An upgrade in the registered directory itself is
  not affected.
- The refusal names each folder, the variable of the compose file that moves it, and the steps to
  a fixed place outside the directory. The suggested place is
  `PAPAIA_WORKSPACE_DIR/addon-data/<name>`: papaia-manager mounts that directory, so its backups
  hold the data.
- Nothing is moved or copied by the command. The folders can be large, belong to the user of the
  container, or be shared on the network.
- A folder no variable names is compared with the new version: when every file of it is there as
  well, it is configuration the version ships (or data already copied) and does not block.
- Files an earlier upgrade left in `previous` are named by the upgrade plan and by `doctor`
  (`addon_data`). `addon rollback` names the files of the version it leaves and goes on: the way
  back from a version that does not work stays open.

**Rejected.** Moving the folders automatically (a half-finished move of a large archive is worse
than a refusal, and a share that points at the old folder would break unnoticed). Carrying the old
absolute path over into the new version's `.env` (the data would stay in a directory the caller
deletes). Only warning (the loss shows much later, when the directory is deleted).

## Amendment 2 (2026-12-16): images named in the `.env`

The text above stands, except that "an upgrade only adds keys" has one exception.

**Context.** papaia-flow, papaia-assist and papaia-data ship their images as active values of
`.env.example`. `addon install` copies them into the bundle, where values are sticky, and the
compose file reads `${PAPAIA_FLOW_IMAGE:-...}`. An upgrade put the new compose file in place,
reported success, and the containers ran the images of the old version (#784).

**Decision.** An image value of the bundle that still is what an installed version shipped (the
registered one or the one `previous` names, in `.env.example` or as the default of the compose
file) follows the new version: it gets the value of the new `.env.example`, or is removed when
that does not set the key. Every other value was set by the operator, stays, and is named in a
warning. Only image references count: a key a compose file takes a whole image from, or a
shipped value with a digest. The values of before the upgrade are recorded in `previous`
(`image_pins`), and `addon rollback` puts them back. The image check lists the images with the
moved values. `addon install --path=DIR` for an installed add-on follows the same rule
(`lib/addon_image_pins.py`).

**Why.** The bundle cannot tell a copied value from a chosen one, but the shipped files can: an
equal value was not chosen. Keeping it silently runs old software under a new version number.

**Alternatives considered for it.**

- **Change the add-ons only**, so that `.env.example` names no image. Rejected as the only
  measure: installed bundles keep the values, and third-party add-ons may ship them.
- **Refuse the upgrade until the operator has edited the `.env`.** Rejected: every installation
  with the shipped values would stop at a step that has one right answer.
- **Let every changed default follow.** Rejected: for settings other than images an unchanged
  value may be a choice, and the plan already names them.

## Alternatives considered

- **Replace the files in place and re-run `install`** (what the manager did) — the gate runs
  after the damage, and there is nothing to roll back to.
- **`--ref` and `git archive` inside the CLI** — the CLI has no catalogue concept, and
  overwriting a checkout the operator manages would be destructive.
- **Stop, swap the directory, start** — more downtime for no gain: Compose recreates changed
  services by itself, and `--remove-orphans` removes the services a newer version dropped.
- **Roll back automatically when the new containers fail** — see above; `upgrade` makes the
  same choice.
- **Fold the listing into `addon components`** — that verb answers what software runs inside
  an add-on, for registered add-ons only; the listing also needs the path, the verdict and
  `previous`.

## References

- [ADR 0002](0002-addon-core-compatibility-gating.md) — the compatibility gate that runs first.
- `papaia-ctl backup --only` and `restore-scoped` — the add-on scoped restore point.

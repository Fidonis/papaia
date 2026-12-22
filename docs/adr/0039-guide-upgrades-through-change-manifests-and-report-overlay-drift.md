---
adr: 0039
title: Guide every upgrade through change manifests and report how far the operator's overrides drift from the standard
status: Proposed
date: 2026-12-11
deciders:
  - marko-boehm
tags:
  - upgrade
  - papaia-ctl
  - addon-contract
  - overlay
  - doctor
supersedes: null
superseded_by: null
---

# 0039. Guide every upgrade through change manifests and report how far the operator's overrides drift from the standard

## Context

`papaia-ctl upgrade` moves an installation from release to release in stages
(`tools/lib/upgrade_stages.py`): stage 0 checks add-ons, images, keys and a dry render, stage 1
takes restore point R0 and switches the write lock on, stage 2 moves the checkout, runs the
migrations (`tools/lib/migrations.py`, ledger `migrations/applied.json`) and renders, the
module stages run `addon upgrade` (`tools/lib/addon_upgrade.py`), and `finish` ends the
lock. Every write is a `papaia.audit/1` row. What the machine can do, it does.

What it cannot do reaches the operator only as prose: `CHANGELOG.md`, the add-on changelog
that papaia-manager's upgrade review shows, issue threads. Three kinds of change get lost
there:

- **Choices.** A release adds something an installation may switch on. The paperless add-on
  is about to gain three: the `document.added` event and its relay
  (Fidonis/papaia-addons#127), a scheduled document export (Fidonis/papaia-addons#123) and
  the use of the model gateway (Fidonis/papaia-addons#119). Each needs a yes or no from the
  operator, and none should be on without one.
- **Steps no migration can take.** Some changes need the running stack, a person's decision
  or a system outside the installation: re-running the events setup of paperless once the
  relay is in place is one. A changelog line does not tell anyone whether it was done.
- **Known gaps.** Fidonis/papaia#641: after `restore` to a point taken before an erasure,
  the erased person's Keycloak account is back and the start gate stays open. Until that is
  fixed, an operator who restores must check by hand, and has to know that first.

A jump over several releases makes this worse: the operator reads every changelog in
between or misses something, and nothing records what was decided.

The second gap is the operator's own configuration. Overrides live in two places:

1. **The customer overlay** `$PAPAIA_CONFIG_DIR/overlay/<target>`, the highest render layer
   (`tools/lib/render_core.py`, README "Rendering merges three layers"): YAML and JSON are
   deep-merged (mappings per key, lists appended and de-duplicated, scalars replaced), any
   other file replaces the target as a whole.
2. **Compose override files** the operator adds next to the generated ones:
   `overrides/docker-compose.*.override.yml`, which the core compose loop picks up by glob,
   and `overrides/addons/docker-compose.<addon>-<suffix>.override.yml` with a suffix of the
   operator's own (`deployment.addon_override_files`, for example `-ports`).

Overlay files "survive every upgrade untouched". That is the promise, and also the problem:
nothing tells the operator that the standard now does what the override does, that the
standard changed the very key the override pins, or that the override names a service or
key that no longer exists. Over a few releases an installation drifts away from the
configuration that is tested and supported, and nobody can say how far.

## Decision

### 1. Every release ships a change manifest

The core ships `changes/<x.y.z>.yaml` at the repository root; each add-on ships
`changes/<x.y.z>.yaml` next to its `papaia-app.yaml`, versioned by the add-on's own version.
Like migrations, a release keeps the files of all earlier releases, so a jump finds every
entry in between in the target checkout. The format is `papaia.change-manifest/1`, with a
JSON schema in `tools/schemas/change-manifest.v1.json`. A release without anything to say
ships no file.

*Why in the tree, not a signed release asset:* the manifest comes from the same commit as
the migrations and the code the upgrade runs, resolved from the release tag it checks out
(`tools/lib/sh/upgrade.sh`). The upgrade does not verify a tag signature today, so the
manifest gets exactly the trust the migrations already have, no less and no more; it is
data, and the commands it may name are restricted (below). A separately signed asset would
need a second distribution and trust path for a file that cannot do more than the code
beside it. *Revisit when* release tags are verified cryptographically: the manifest is then
covered without change.

```yaml
format: papaia.change-manifest/1
component: paperless          # "core" or the add-on name
version: 3.1.0                # must equal the file name
entries:
  - id: paperless.events
    kind: optional_feature
    title: Send an event when a document is added
    explanation: >
      paperless-bridge signs a document.added event for every new document, so flows can
      start from it. Off by default; needs the lifecycle profile of the core.
    applies_to: {profiles: [lifecycle]}
    answer: {key: events, default: "no"}
    sets: {env: {PAPERLESS_EVENTS: "on"}}
  - id: paperless.events-setup
    kind: required_action
    title: Run the events setup again
    explanation: The relay replaces the subscription the events setup wrote before.
    applies_to: {env: {PAPERLESS_EVENTS: "on"}}
    automatic: false
    after_lock: true          # the setup writes to Paperless
    steps:
      - "papaia-ctl addon run paperless events-setup"
      - "Check on the add-on's page that the relay shows 'subscribed'."
    verify: {action: events-check, timeout: 60}
```

The values above are illustrative; the add-on defines its own keys.

**Fields.** `id` (unique per component, never reused, `[a-z0-9.-]`), `kind`, `title`,
`explanation`, `applies_to`, `since`, `until`, `migration`, `verify`, `answer`, and per kind
`sets`, `automatic`, `after_lock`, `steps`, `check`.

**Kinds.**

| Kind | The operator | Answer | Blocks completion |
|---|---|---|---|
| `info` | reads it | `ack` | no |
| `optional_feature` | opts in or not; `sets` names what a yes changes | `yes` / `no`, default `no` | no |
| `required_action` | nothing if `automatic: true` (its `migration` did it); otherwise follows `steps` | `done` once `verify` passes | yes |
| `known_gap` | is warned; `check` names the command that finds the gap | `ack` | no |

- `sets` is limited to what the core already writes on the operator's behalf: keys of the
  component's `.env` (the add-on's bundle `.env`, or the root `.env` for the core) and core
  profiles to add. No free commands. A yes is applied by the same writers `setup` and
  `addon upgrade` use, in the render of the component's stage.
- `automatic: true` runs as a migration in its component's stage: for the core
  `migration: <id>` names a script of `tools/migrations/`, and the entry is `done` when that
  id is in `migrations/applied.json` and its `verify` (if any) passes; for an add-on it is a
  step its `addon upgrade` performs, confirmed by `verify`.
- `verify` and `check` are either `ctl: [<papaia-ctl subcommand and arguments>]` of the
  target checkout, or `action: <name>` of an action the add-on declares under `actions:`
  (run as `addon run` runs it). No shell. Exit 0 passes, 1 fails, anything else is an error
  and counts as failed. Only the exit code and a count line are recorded, never the output:
  a check such as `person verify-erasures` may name persons.

**Applicability.** `applies_to` holds `profiles`, `addons`, `security_profile`,
`topology` (`single`, `distributed`) and `env` (`KEY: value` equality on the rendered `.env`
of the component). Keys are AND-ed, list items OR-ed; there are no expressions. A missing
`applies_to` applies everywhere. An `env` condition is evaluated after the answers of the
same run, so `paperless.events-setup` applies when the operator just answered yes to
`paperless.events` or had the key on already. `since` is the first version the entry concerns
(default: the file's version; a known gap may name an earlier one); `until` is the version
from which it no longer applies, typically the release that closes a known gap.

**Add-on manifests bind whenever present.** A core that understands
`papaia.change-manifest/1` treats an add-on's `changes/` exactly like its own; the add-on
declares nothing extra, and no contract generation is added: the folder is not a seam of
the manifest, and a core that does not know it ignores it. `requires` cannot ask for a
manifest-capable core: it gates on contract generations only (`requires.addon_api`,
ADR 0002) and has no core-version minimum; `papaia_compat` is read only as a fallback
without `requires.addon_api`. An add-on whose required step must not be skipped on an
older core therefore also guards that step itself (the affected feature stays off, or its
own health check reports the step as open) until its `requires.addon_api` minimum reaches a
generation that only manifest-capable cores serve. *Why no bump:* a generation would refuse
every add-on on older cores for a file those cores can safely ignore. *Revisit when* the
next generation is added for another reason: its row then also records manifest support.

### 2. `upgrade` walks through the entries and records the answers

**Collecting.** In stage 0, for the core and for every active add-on with a module stage in
the plan, the entries of every file with `installed < version ≤ target` (the half-open bound
of `migrations.pending`) are collected, minus those whose `applies_to` does not match, whose
`until ≤ target`, or which `changes/answers.json` already records with a final answer. The
installed core version is `upgrade.resolve_current_version`; an add-on's is the version of
its registered manifest, its target the manifest under `--addon-path`. A module that stays at
its version contributes nothing.

**Asking.** Stage 0 asks every question before R0 is taken and the write lock is switched
on, in the order core, then modules in stage order, then by file version. Nothing changes
before the operator has answered; a run abandoned at a question leaves the installation as
it was. `--dry-run` lists the
entries, the default answers and the verify commands and asks nothing. Non-interactive runs
take an answer file, `upgrade --answers=FILE`, format `papaia.upgrade-answers/1`, the
pattern of `setup --answers` (`setup_answers.load_file`): a YAML mapping with `format`,
keys `<component>/<entry id>`, unknown keys refused, at most 64 KiB, an invalid value asked
again on a terminal and otherwise the run stops naming every key. A missing answer to an
`optional_feature` is its default `no`; a missing `ack` stops a run without a terminal
unless `-y` is given, which acknowledges `info` and `known_gap` but never answers a
`required_action`. The file holds no secrets: new secret values of an add-on keep coming
from `addon upgrade --answers-file` (`addon_upgrade.collect_answers`), the separate command's
own KEY=VALUE file.

*Why one file in the setup pattern:* operators and the manager already write
`papaia.setup-answers/1`; the same loader rules (format key, refusal of unknown keys, size
limit, ask again only on a terminal) give the same behaviour and error messages. Keying by
`<component>/<entry id>` keeps one file valid across a jump over several releases.
*Revisit when* the staged upgrade itself has to supply new secret values of add-ons.

```yaml
format: papaia.upgrade-answers/1
core/core.restore-erasure-gap: ack
paperless/paperless.events: "yes"
paperless/paperless.export: "no"
paperless/paperless.model-gateway: "no"
```

**Recording.** Each answer is one `papaia.audit/1` row (event `upgrade_change`, operation
`upgrade.change.<kind>`, detail: upgrade id, component, entry id, answer, verify result) and
one record in `$PAPAIA_CONFIG_DIR/changes/answers.json` (`papaia.change-answers/1`: per
component and entry id the answer, version, time, verify result and time). The file lives
next to `migrations/applied.json` and, like it, is part of every restore point, so a rollback
to R0 also returns to the answers of the old version. *Why there and not under `state/`:*
`backup` never archives `state/`, and the answers belong to the configuration they shaped.

**Doing.** `optional_feature` answers are applied in the render of their component's stage.
`automatic` actions run as migrations in their stage and are verified right after it.
Manual `required_action` entries are shown with their steps once the stage that introduces
them has the new code running: their steps need it. The run then stops under the write lock
with status `awaiting_action` in `upgrade.json` (schema `papaia.upgrade-state/2`, new field
`actions`); `upgrade --resume` runs only the open verifies and, once they pass, continues
with the next stage. The upgrade is not complete until every verify passes: `finish` does
not run, `upgrade --finalize` refuses, and `rollback` stays available.

**Steps that need writes.** The write lock refuses every write of every module
(docs/halt.md), so a step that writes through a module, such as the paperless events setup,
cannot succeed under it. Such an entry sets `after_lock: true`: its stage does not wait for
it, `finish` ends the lock, shows its steps and the run stays `awaiting_action` until its
verify passes (`upgrade --resume` again runs only the verify). Everything else stays under
the lock.

*Why under the lock by default:* the lock protects the way back to R0; a step done on the
new code while people already write would lose those writes on a rollback. The
`after_lock` exception exists because the lock as built cannot let an operator's step
write while it refuses everyone else's. *Revisit when* the write lock can admit the
operator's own calls; `after_lock` then becomes unnecessary.

`doctor upgrade_changes` fails while a required action of the installed versions is open,
and warns for every known gap that applies, naming its `check`.

**Later, the manager.** `upgrade --dry-run --json` carries the entries; papaia-manager shows
them on a review page and hands its answers to the core as an answer file through a typed
call, as it does for `addon upgrade`. Not part of this decision's first step.

**Example from this release cycle.** Written for core 1.12.0, the manifest would read (the
check names the command proposed in Fidonis/papaia#648):

```yaml
format: papaia.change-manifest/1
component: core
version: 1.12.0
entries:
  - id: core.restore-erasure-gap
    kind: known_gap
    title: Erased accounts may return after a restore
    explanation: >
      After a restore to a point taken before an erasure, an erased person's Keycloak
      account may be back and active, and the start gate stays open (Fidonis/papaia#641).
      Run the check after every restore until the release that fixes it.
    applies_to: {profiles: [lifecycle]}
    since: 1.11.0
    check: {ctl: [person, verify-erasures], timeout: 300}
  - id: core.idp-console-window
    kind: info
    title: The Keycloak admin console opens for a recorded window only
    explanation: See "Keycloak admin console window" in the README (ADR 0038).
```

and paperless would ship `paperless.events`, `paperless.export` and
`paperless.model-gateway` as optional features (default no) and `paperless.events-setup` as
a manual required action.

### 3. Drift of the operator's overrides from the standard

**What is compared.** For every overlay file and every operator Compose override file, the
override is compared with the **standard**: the same target rendered by the target release
without the operator's layer. For a render target that is `_effective_text(...,
overlay_text=None)`, which `render-preview` already uses, so the standard cannot drift from
what a render writes. For Compose it is `docker compose config --format json` of the
project without the operator files (base files plus generated overrides), so both sides are
in Compose's normalised form.

**Telling generated from operator files.** Every generated override starts with one fixed
first line, `# papaia-ctl: generated override, do not edit`, written through one helper of
`common`. Today the generators write different headers or none: `gen_override` writes bare
YAML, `direct_ports` and `chat_optin` write comments of their own. Every file in
`overrides/` or `overrides/addons/` without the marker is the operator's. Since every render
regenerates the overrides, the first render of the release that adds the marker stamps all
of them; in the stage 0 of the upgrade into that release, a file without the marker that
the target's dry render would write counts as generated. *Why a marker and no new folder:*
existing operator files stay where they are and keep working, and no table of generator
names can fall out of date. *Revisit when* a generator writes a file the operator is meant to
edit.

**Baseline.** At the end of every `setup` and every completed upgrade, the core stores the
standard's value at every path an override touches, and the sha256 of each whole-file
target, in `$PAPAIA_CONFIG_DIR/changes/drift-baseline.json`. "The standard changed" means:
different from that baseline.

**Classes per key** (a key is a leaf path; the units below):

| Class | Meaning |
|---|---|
| `redundant` | the standard has the same value: the override does nothing |
| `overriding` | the standard has another value, unchanged since the baseline: a deliberate customisation |
| `conflicting` | the standard has another value and changed it since the baseline |
| `additive` | the standard has no such key and never had it (a new endpoint, a new label) |
| `orphaned` | the key, its service or its render target existed in the baseline and is gone |

A file is `redundant` when all its units are, `partly redundant` when some are,
`conflicting` when any unit is, `orphaned` when its target or every unit is.

**Units of comparison.**

- *Render targets, structured* (the render's own merge): a mapping is compared per key,
  recursively; a scalar as a value. A list item is a unit of its own, identified as the
  render identifies it (`repr` of the item), so it is `redundant` if the standard list holds
  it and `additive` otherwise; list items never conflict. Where the render treats a list as
  keyed (today LiteLLM's `model_list`, keyed by `model_name`, `_without_overridden`), the
  item is compared as a mapping under that key.
- *Render targets, other files*: the whole file is one unit (bytes equal: `redundant`).
- *Compose*, following Compose's merge of override files: mappings per key; `environment`
  and `labels` per variable or label after normalisation to a mapping (list and mapping
  forms compare equal); `command`, `entrypoint` and `healthcheck.test` replace and are
  compared whole; `volumes`, `devices`, `secrets` and `configs` are keyed by the target
  path in the container; `ports` by target, published port, protocol and host address; other
  sequences (`cap_add`, `cap_drop`, `dns`, `security_opt`, `tmpfs`, `expose`, `extra_hosts`,
  `env_file`) merge as a union and are compared per item. A `!reset` or `!override` tag is
  `overriding` unless the standard already has the result. A service only the override
  names is `additive`, or `orphaned` if the baseline had it.

**Distance to the standard.** The report sums the units per class and per file: "distance:
2 files, 9 keys (5 overriding, 1 additive, 2 conflicting, 1 orphaned); 4 redundant keys can
be archived". Distance 0 means the installation runs the standard.

**At upgrade.** Stage 0 computes the drift against the target's standard (it renders the
target dry already). `conflicting` and `orphaned` units are entries of the walk-through
like an `info` and need an `ack` (answer key `drift/<file>#<path>`); `redundant` units come
with an offer to archive. The baseline moves to the target's standard when the run
completes.

**Permanently.** `doctor overlay_drift` prints the summary. It passes with nothing
redundant, conflicting or orphaned. `redundant` and `partly redundant` warn on every
security profile. `conflicting` and `orphaned` warn by default and fail under the security
profile `kritis` (a new row of the table in `tools/lib/security_profile.py`, ADR 0022).
`overriding` and `additive` never warn: customising is allowed. `papaia-ctl overlay drift
[--json]` prints the full report. *Why:* a redundant override is harmless clutter; a
conflicting or orphaned one means the installation runs a configuration nobody tested,
which `kritis` does not accept. *Revisit when* operators of `kritis` installations report
deliberate conflicts they must keep.

**Archive, never delete.** `papaia-ctl overlay archive <file> [--redundant-only]` moves the
file, or writes it without its redundant units, and keeps the original under
`$PAPAIA_CONFIG_DIR/overlay-archive/<timestamp>/<path>` (mode as the original, one audit row
`overlay_archive`). Nothing is archived without a yes; `-y` alone never archives. The answer
file may set `drift/archive: redundant`.

**Out of scope.** `.env` values, of the core and of add-on bundles: setup answers and sticky
values are the standard path, not overrides, and telling an operator's value from a new
default needs its own design (follow-up: `.env` drift); the settings files under `overlay/platform/`, owned
by `papaia-ctl settings`; `overlay/knowledge-map/`, which merges per source id; files the
operator edits in the checkout or in rendered targets (every render overwrites them);
judging whether an override is wise. The check reports; it changes nothing on its own.

**As implemented.** Three details differ from the text above, for reasons found while
building it.

1. The Compose standard is read from the files, merged as Compose merges them, not from
   `docker compose config`: stage 0 runs before the target's environment files exist, so
   Compose could not interpolate them. A value with `${...}` is therefore compared as text,
   and a literal that equals its default shows as `overriding`, never as `redundant`.
2. The text above lets stage 0 treat an unmarked file as generated when the target's dry
   render would write it. Stage 0 runs the installed release's code, which cannot render the
   target's overrides dry, so a file without the marker that carries the old header
   `# Generated by papaia-ctl`, or whose name a generator writes (read from the generators'
   constants, plus the registered add-ons and the tags they use), is listed as "generated,
   not marked yet" and never compared. That is a transition rule: the marker stays the rule,
   and a test fails when a generator writes a name the list does not know.
3. The baseline holds a digest of the standard's value, never the value, which may be a
   secret. The acknowledgments of the drift are audit rows, not entries of
   `changes/answers.json`, and on a terminal stage 0 asks about them as one group.

## Consequences

- **Positive**: every choice, manual step and known gap of a release reaches the operator
  once, at the right time, in the order of the jump, and the decision is recorded. An
  upgrade is not complete while a required step is open, which `doctor` and the manager
  show. Optional features stay off unless someone says yes. Operators and maintainers can
  see how far an installation has moved from the tested configuration and remove what the
  standard took over without losing it.
- **Negative**: every release, core and add-on, has to write and review a manifest; a
  forgotten entry is as invisible as before. Verify commands are code that has to work on
  every installation they apply to. An upgrade can now wait under the write lock for a
  manual step, or stay open after the lock for an `after_lock` step. The drift check needs `docker compose config` and a dry render, which
  makes `doctor` slower. Every generator must write the marker line; one that forgets it
  shows up as an operator file.
- **Neutral**: `CHANGELOG.md` stays the human summary. Migrations, stages, the write lock,
  R0 and the rollback key are unchanged. Add-ons without `changes/` behave as today; no new
  contract generation is needed for the file itself.

## Alternatives considered

- **Release notes only** (today): nothing is asked, nothing recorded, a jump over several
  releases hides entries, and a known gap is read or not.
- **Fully automatic migrations only**: works for reshaping files, not for a choice the
  operator owns, for steps that need the running stack or an outside system, or for a gap
  that is not fixed yet. Switching features on silently would break "off by default".
- **Entries in `CHANGELOG.md` with markers**: one file to write, but the changelog is
  written for people and cut at release time; parsing it ties the upgrade to its wording.
- **Entries inside the add-on manifest `papaia-app.yaml`**: the manifest describes one
  version; the history between two versions does not belong there and would need a new
  contract generation.
- **No drift check**: overlays stay "untouched" and silently diverge; support cannot tell a
  standard installation from a customised one.
- **Three-way merge of overrides on upgrade** (as Debian does for conffiles): changes the
  operator's files automatically; the operator owns them, so the check only reports and
  offers to archive.

## References

- `tools/lib/upgrade.py`, `tools/lib/upgrade_stages.py`, `tools/lib/migrations.py`,
  `tools/lib/addon_upgrade.py`, `tools/lib/setup_answers.py`, `tools/lib/render_core.py`
  (`_effective_text`, `_deep_merge`), `tools/lib/gen_override.py`,
  `tools/lib/deployment.py` (`addon_override_files`), `tools/lib/doctor.py`
- README: `upgrade`, "Rendering merges three layers"; docs/deployment.md "Upgrading to a new
  release"; docs/architecture.md section 13 "Customer Overlay"
- [ADR 0002](0002-addon-core-compatibility-gating.md),
  [ADR 0008](0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md),
  [ADR 0022](0022-one-security-profile-for-the-whole-installation.md),
  [ADR 0038](0038-open-the-admin-console-at-the-edge-for-a-recorded-window.md)
- Compose specification, "Merge and override"
- Fidonis/papaia#641, Fidonis/papaia-addons#119, Fidonis/papaia-addons#123,
  Fidonis/papaia-addons#127

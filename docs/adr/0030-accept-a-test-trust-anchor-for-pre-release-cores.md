---
adr: 0030
title: Accept a test trust anchor for pre-release cores
status: Accepted
date: 2026-11-25
deciders:
  - WilhelmSebastian
tags:
  - release
  - security
  - supply-chain
supersedes: null
superseded_by: null
---

# 0030. Accept a test trust anchor for pre-release cores

## Context

Before `start` and `upgrade` run an image, and before `pairing confirm` records an exchange
right, the core checks the signed suite bill of materials of its version
(`compat/suite-<version>.yaml`, lib/suite.py). The only anchor is the release key pinned in
the checkout, `compat/release-key.pub`, and the file must have the scope `delivery`; image
signatures are then checked against the key of that file (lib/images.py).

The release key signs deliveries only. A release candidate is built and signed before the
release, with a local test key, and described by a bill of materials of scope `test`. Such a
file cannot be used for `start`, `upgrade` or `pairing confirm`, so no candidate can be
tested end to end against the very checks that guard a delivery. Skipping the checks
(`--insecure-images`) tests nothing of them and does not cover `pairing confirm`.

## Decision

A pre-release core accepts a second, explicit anchor for one command:
`--test-trust-anchor=FILE`, a P-256 public key file as `cosign generate-key-pair` writes it.

- **Commands.** `start`, `upgrade`, `pairing confirm`, `pairing list` (it shows the digest
  `confirm` needs) and `suite verify`. Every other command refuses the option.
- **Pre-release cores only.** The core `VERSION` must be a SemVer version with a
  pre-release part and no build metadata (`1.10.0-rc.1`). It is read first; on a release
  version, or on any doubt about it (missing, unreadable, malformed), the command is refused
  before the key, the bill of materials, the image list or anything else is read. In an
  `upgrade` the installed core checks its version when the command starts, and the target
  checks its own before its bill of materials is read, so both must be pre-releases.
- **Scope `test`, exactly that key.** The bill of materials of the core's suite must have
  the scope `test`, the suite of the core version, an embedded key that hashes to the
  fingerprint of FILE, and a signature that holds with it. Image signatures are checked
  against that key, as they are against the release key of a delivery.
- **The release path does not change.** Without the option, nothing differs: the pinned
  `compat/release-key.pub` stays the only anchor, a `delivery` bill of materials needs it, a
  `test` bill of materials is refused. With the option, a `delivery` bill of materials is
  refused, and the pinned key is neither read nor changed. The option combines with neither
  `--insecure-images` nor an upgrade's release-key anchor.
- **Never implicit.** Only the command line sets it. No environment variable, configuration
  file or stored state turns it on; `papaia-ctl` takes the option out before the command
  runs and resets its variable when its libraries load. Nothing of it is written except the
  audit rows; the next command is strict again.
- **Visible.** A banner on standard error opens and closes the command (key fingerprint,
  scope `test`, "NOT FOR PRODUCTION", correlation id, exit code at the end). Every check of a
  bill of materials with the anchor writes one `papaia.audit/1` row, event
  `test_trust_anchor_used`, to `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`: the command, the
  key fingerprint, the digest of the bill of materials, the core version, the host login of
  the operator and the correlation id, with result `allowed`, or `denied` when the file does
  not verify. No key material and no content of the file is written.

## Consequences

- **Positive**: candidates are tested through the same digest, signature, scope and pairing
  checks as a delivery. A test key can never vouch for a release core or for a `delivery`
  file, and every use is on record.
- **Negative**: a second anchor exists in code. Its reach is bounded by the version gate:
  whoever controls a pre-release checkout could also change its code, so the gate adds no
  trust a release core does not already have.
- **Neutral**: an `upgrade` with the option writes a row for the target check and one when
  its second phase starts the stack, under one correlation id, as `--insecure-images` does.

## Alternatives considered

- **Sign candidates with the release key.** Rejected: the release key would sign files that
  are never delivered, and a candidate file would differ from a delivery in scope only.
- **A switch in the configuration or an environment variable.** Rejected: it would outlive
  the command and could stay on in production.
- **Skip the checks with `--insecure-images`.** Rejected: it tests none of the checks and
  does not reach `pairing confirm`.

## References

- ADR 0002 (contract generations), lib/suite.py, lib/images.py, lib/prerelease_anchor.py
- README, "Image pinning and signatures"

## Amendment 1 (2026-11-26): `setup` in its pairing step

The text above stands unchanged; this amendment widens the commands by one.

**Context.** The last steps of `setup` read the bill of materials: the pairing step shows
the pairings of the signed file with the sha256 of the list (`pairing list --digest`,
`pairing list`) and confirms them on an explicit decision (`pairing confirm`), and the module
offer after it names the modules the file allows. Both trust only the pinned release key. A
release candidate has no release key, so `setup` on a candidate stops with exit code 3
("no trust anchor"). A candidate could be started and upgraded with the test anchor, but
never set up, so neither a fresh installation nor the base of an upgrade test could be built
from it.

**Decision.** `setup` takes `--test-trust-anchor=FILE` under every rule of the decision
above: pre-release `VERSION` read first and refused on a release version or any doubt, scope
`test`, exactly the key of FILE, never implicit, banner at the start and the end of the
command, one `papaia.audit/1` row `test_trust_anchor_used` per check of a bill of materials.
The option reaches only the two steps of `setup` that read the bill of materials:

- the pairing step: `pairing list --digest`, `pairing list` and `pairing confirm` (with
  `--approve-pairings=<sha256>` or a confirmation on the terminal; `-y` still never
  confirms);
- the module offer after it, which reads the same file (audited as `module-offer`).

Every other step of `setup` is unchanged and reads no bill of materials. Without the option
a candidate with a `test` bill of materials still stops `setup` with exit code 3 and the
named cause; a release core and the `delivery` path stay strict.

**Why.** A candidate must be set up before it can be started; the joint test of a release
candidate needs both a fresh installation and an upgrade base set up from candidate
checkouts, through the same pairing confirmation as a delivery.

**Alternatives considered.**

- **Show the pairings only when a release key exists.** Rejected: a core without an anchor
  would skip the confirmation silently instead of failing closed, and setup would complete
  without the list ever being confirmed.
- **Skip the pairing step on pre-release cores.** Rejected: the confirmation path of the
  candidate would go untested.

## Amendment 2 (2026-11-26): `restore` and `restore-scoped` in their image checks

The text above and amendment 1 stand unchanged; this amendment widens the commands by two.

**Context.** A restore checks images before anything runs again: the images of the Keycloak
profile, with the runner of the admin steps (ADR 0033), before the pending post-restore
step; the images of each restored add-on before it starts; and, for a whole restore, the
images of the `start` it ends with. Each check trusts only the pinned release key. A release
candidate has no release key, so `restore` and `restore-scoped` on a candidate stop with
exit code 3 before Keycloak starts ("no trust anchor"). A candidate could be set up, started
and upgraded with the test anchor, but never restored.

**Decision.** `restore` and `restore-scoped` take `--test-trust-anchor=FILE` under every rule
of the decision above: pre-release `VERSION` read first and refused on a release version or
any doubt, scope `test`, exactly the key of FILE, never implicit, banner at the start and the
end of the command, one `papaia.audit/1` row `test_trust_anchor_used` per check of a bill of
materials (operation `restore`, and `start` for the check of the closing `start`). The
option reaches only the image checks named in the context; reading the restore point, the
key of the backup, the archives and every other step of the restore are unchanged. Without
the option a candidate with a `test` bill of materials still stops the restore with exit
code 3 and the named cause; a release core and the `delivery` path stay strict.

**Why.** Backup and restore of a release candidate can be accepted only when the candidate
can be restored, through the same image checks that guard the restore of a delivery: a
whole restore and the scoped restores of single modules (Me, the connection registry).

**Alternatives considered.**

- **Skip the image check in restore on pre-release cores.** Rejected: the restore path of a
  candidate would run unchecked images, and a pre-release core would fail open instead of
  closed.
- **Restore with `--insecure-images`.** Rejected: it tests nothing of the checks and leaves
  the restore path of a delivery untested.

## Amendment 3 (2026-12-02): `addon install` and `addon start` in their image checks

The text above and amendments 1 and 2 stand unchanged; this amendment widens the commands by
two.

**Context.** `addon install` checks the images of an add-on before it registers it, and
`addon start` before it starts it (lib/sh/addon.sh, `_verify_addon_images`). Both checks
trust only the pinned release key. A release candidate has no release key, so the dispatcher
refused `--test-trust-anchor` for both commands, and a module candidate could be installed or
started on a candidate core only with `--insecure-images`, which tests nothing of the checks.
lib/prerelease_anchor.py already listed `addon-install` and `addon-start` among the audit
labels of the checks that other commands run inside them.

**Decision.** `addon install` and `addon start` take `--test-trust-anchor=FILE` under every
rule of the decision above: pre-release `VERSION` read first and refused on a release version
or any doubt, scope `test`, exactly the key of FILE, never implicit, banner at the start and
the end of the command, one `papaia.audit/1` row `test_trust_anchor_used` per check of a bill
of materials (operation `addon-install` or `addon-start`). The option reaches only the image
check of the add-on; the compatibility gate, the registration, the certificates and every
other step of the two commands are unchanged.

`addon upgrade` and `addon rollback` do not take the option. Their image check runs only
after the add-on already points at the other version (when they recreate a running add-on,
or in the scoped restore of `addon rollback --restore-data`), and `addon upgrade` of a
stopped add-on or with `--no-restart` checks no image at all. A candidate upgrade of an
add-on is therefore tested as `addon stop`, `addon upgrade --no-restart` and `addon start`
with the option, which checks the images before anything starts.

**Why.** The candidate run of a suite release installs and starts the module add-ons on a
candidate core; it must pass the same image checks as a delivery instead of skipping them.

**Alternatives considered.**

- **Install and start module candidates with `--insecure-images`.** Rejected: it tests none
  of the checks of the add-on path.
- **Let `addon upgrade` and `addon rollback` take the option too.** Rejected for now: their
  check runs after the switch to the other version, so a refusal leaves the add-on pointing
  at that version without its containers recreated. The stop, upgrade and start sequence
  above reaches the same check before anything starts.

## Amendment 4 (2026-12-13): the question round of `setup` and the offer check of `addon install`

The text above and amendments 1 to 3 stand unchanged; this amendment names two more steps
that read the bill of materials.

**Context.** The question round of `setup` (`--answers=FILE` or the questions on the
terminal) takes the modules of its row 6 from the same offer as the module offer after the
pairing step, and `addon install` checks with that offer that Paperless is offered (its gate
is in the bill of materials). Both read the offer without the anchor, so on a candidate core
`setup --answers=FILE --test-trust-anchor=FILE` stopped in the round with "signature:
verification failed", and `addon install paperless --test-trust-anchor=FILE` was refused by
the offer check after its image check had passed with the same anchor.

**Decision.** With the option, both read the bill of materials of scope `test` against the
key of FILE, under every rule of the decision above, audited as `module-offer`. The round
writes nothing else; without the option nothing changes.

**Why.** A candidate is set up and its modules installed through the same steps as a
delivery; a step that reads the bill of materials without the anchor stops the candidate run
at a point the delivery passes.

## Amendment 5 (2026-12-16): `addon upgrade` and `addon rollback`

The text above and amendments 1 to 4 stand, except for one paragraph of amendment 3: that
`addon upgrade` and `addon rollback` do not take the option is superseded here.

**Context.** Amendment 3 left the two commands out because their image check ran only after
the switch to the other version, and named stop, `addon upgrade --no-restart` and `addon
start` as the way to test a candidate. Both reasons are gone. `addon upgrade` checks the
images of the new version before it changes anything, and moves the registration back when
the check after the switch refuses. And the sequence does not work for Paperless: both
commands read the bill of materials in their offer check (its gate must be listed), always
against the release key, so on a candidate core they refused with "signature: verification
failed" whatever the options (#779).

**Decision.** `addon upgrade` and `addon rollback` take `--test-trust-anchor=FILE` under
every rule of the decision above. It reaches the offer check (audited as `module-offer`) and
the image checks (`addon-upgrade`, `addon-rollback`, and `restore` for `--restore-data`),
also when a refused `addon upgrade` moves the registration back by itself. It does not go
with `--insecure-images`, also where no container is recreated and no image is checked. All
rows of one command carry the correlation id the banner names; `addon install` wrote them
under another one.

A release core is unchanged: it refuses the option before anything else is read, and without
the option both checks use the pinned release key.

**Why.** An upgrade of Paperless is tested on a candidate core before the bill of materials
is signed with the release key, through the checks a delivery passes.

**Alternatives considered.**

- **Skip the offer check with `--insecure-images`.** Rejected: that option exists on release
  cores too, and Paperless without its gate trusts a request header.
- **Skip the offer check on a pre-release core.** Rejected: a candidate would fail open, and
  the check would go untested.

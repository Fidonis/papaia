---
adr: 0042
title: Let the requester approve a write pairing while four eyes is off
status: Proposed
date: 2026-12-14
deciders:
  - WilhelmSebastian
tags:
  - security
  - pairings
  - audit
supersedes: null
superseded_by: null
---

# 0042. Let the requester approve a write pairing while four eyes is off

## Context

A write pairing (effect `w` or `d`) is assigned only after a second host account approves
it (security 1.4, ADR 0034). The same person was refused "whatever `approvals.four_eyes`
says". The bill of materials of suite 1.12.0 records several write pairings the platform
needs to work as designed, among them `papaia-me -> papaia-prefs (rw)`: until a second
person approves it, Mein Bereich cannot store a person's language and appearance and
answers every change with 503.

Many installations have one administrator on one host account. They cannot meet the rule
at all, short of creating a second host account that the same person uses; the rule then
records a second person who does not exist. The architecture already states the limit of
the control: the account that owns the configuration directory holds the identity
provider's admin credentials and can edit `pairings.yaml` by hand, so "the second approval
is an organisational control with audit evidence, not a barrier against that account".

The platform has one four-eyes setting, `approvals.four_eyes` (E-18): `on` needs a second
person for the modules' approvals, `off` lets the submitter approve with the audit flag
`selbstfreigabe`; it is always `on` in security profile `kritis`. Its default is `off`.

## Decision

1. While `approvals.four_eyes` is `off` in effect (the stored value or the default `off`;
   never in security profile `kritis`), the host account that asked for a write pairing
   may approve it: `pairing approve` confirms it with `requested_by` and `confirmed_by` naming that
   account. A write pairing not yet recorded is confirmed at once.
2. The audit row of such an approval carries `detail.selbstfreigabe: true` (papaia.audit/1
   revision 1.4.0), like a self-approval in a module.
3. Pairings confirmed before stay as they are; the rule changes only who may approve from
   now on. An installation that wants the second person sets `approvals.four_eyes on`
   (the release notes say so). A setting or profile that cannot be read keeps it.
4. The realm sync honours a self-approved write pairing only while the setting is `off`.
   Once `approvals.four_eyes` is `on` (or the profile is `kritis`) it waits for a second
   person again: it is not assigned, the realm sync removes its scope and prints a note,
   `pairing list` shows it as waiting, and `pairing approve` by another host account
   confirms it.
5. A write pairing without `requested_by` or `confirmed_by` is still refused.

The chat relay's opt-ins (`papaia-ctl addon chat allow`) and data class ceilings
(`catalog ceiling approve`) keep their rule for now; they can follow the same decision.

## Consequences

- A single administrator approves the pairings of the bill of materials alone; Mein Bereich and the manager can store language and appearance.
- The audit trail tells a self-approval from an approval by a second person.
- Switching four eyes on later withdraws every self-approved write pairing at the next
  realm sync; the operator sees which in the note and in `pairing list`.
- Installations that never set the value now let the requester approve; their operators
  set `approvals.four_eyes on` to keep the second person (upgrade note).

## Alternatives considered

- **A second host account for the same person.** Works today, but records a second person
  who does not exist; the audit evidence would be false.
- **Only a stored `off` counts.** Keeps every installation as it was, but `settings set
  approvals.four_eyes off` writes nothing while `off` is in effect, and audit revision
  1.4.0 has no row for a change from `off` to `off`: the operator could not state it.
- **A separate setting for pairings.** Refused by E-18: `approvals.four_eyes` is the only
  four-eyes setting of the platform.

## References

- ADR 0034 (second host account approves as root)
- `docs/architecture.md`, "Pairing approval"
- README, `papaia-ctl settings`

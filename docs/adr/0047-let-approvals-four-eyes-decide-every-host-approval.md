---
adr: 0047
title: Let approvals.four_eyes decide every approval of the host
status: Proposed
date: 2026-12-16
deciders:
  - WilhelmSebastian
tags:
  - security
  - pairings
  - audit
supersedes: null
superseded_by: null
---

# 0047. Let approvals.four_eyes decide every approval of the host

## Context

`approvals.four_eyes` (E-18) is the only four-eyes setting of the platform; its default is
`off`, and it is always `on` in security profile `kritis`. ADR 0042 let the requester
approve a write pairing while it is off, but kept a second person in several places
whatever the setting says:

- a write pairing whose audience serves data class `vertraulich` (`confidential`) or above,
  or whose class cannot be determined (ADR 0042 point 6), among them the pairings of the
  bill of materials with `papaia-connect`, `papaia-work-me`, `mcp-paperless` and
  `mcp-qdrant`;
- a chat opt-in of an add-on with a tool that writes, sends or deletes
  (`addon chat allow`);
- a data class ceiling of a catalog entry (`catalog ceiling approve`);
- a service account at the Paperless gate (`paperless-gate approve`).

Installations with one administrator on one host account cannot meet any of these rules.
The workplace cannot reach the archive or the knowledge base, Mein Bereich cannot list or end
mandates, and no add-on with write tools reaches the chat, short of a second host account
that the same person uses. That records a second person who does not exist, the outcome
ADR 0042 already rejected. The limit of the control stays as stated there: the owner of the
configuration directory can edit these files by hand, so the second approval is an
organisational control with audit evidence, not a barrier against that account.

## Decision

1. `approvals.four_eyes` decides every approval that papaia-ctl records on the host: write
   pairings, chat opt-ins, data class ceilings and admissions at the Paperless gate. No data
   class and no effect keeps a second person while the setting is `off` in effect (the
   stored value or the default `off`).
2. While it is `on`, and always in security profile `kritis`, each of them needs another
   host account than the one that asked, as before; the same person is refused and audited
   (`same_person`).
3. While it is `off`, the host account that asks approves alone. The audit row carries
   `detail.selbstfreigabe: true`. A chat opt-in of read tools only, as before, needs no
   approval while the setting is off and carries no flag.
4. A self-approval counts only while the setting stays `off`. Once it is `on` (or the
   profile is `kritis`) it waits for a second person again: the realm sync removes the
   pairing's scope and the relay's entry, the catalog render ignores the ceiling, the
   Paperless gate list drops the account, and the list commands show each as waiting. A
   setting or profile that cannot be read keeps the second person.
5. ADR 0042 point 6 and its paragraph on the chat relay's opt-ins and ceilings are replaced
   by this record. The realm sync no longer refuses a write opt-in of the relay that names
   one host account twice; it counts it as point 4 says.
6. Not covered yet: the requests papaia-audit decides (the resolution of pseudonyms, the
   deletion lock, the recertification of the permission report, information and erasure of
   a person without an account). Their two-person rule is also part of the audit store's
   schema, so changing it needs a schema migration and a new image; it follows separately.

## Consequences

- A single administrator sets up an installation alone, including the pairings of the
  workplace with Paperless and Qdrant and of Mein Bereich with the connection registry.
- Data class `vertraulich` and above no longer forces a second person by itself. An
  installation that holds such data and wants the second person sets
  `approvals.four_eyes on`, or runs in profile `kritis` (release notes say so).
- The audit trail tells every self-approval from an approval by a second person.
- Switching four eyes on later withdraws every self-approval of these four kinds at the next
  realm sync or catalog render; the operator sees which in the notes and list commands.
- `realm_sync.audience_classes` and the class threshold for pairings are removed; the data
  class of an audience no longer takes part in approvals.

## Alternatives considered

- **Keep the class exception and document a second host account.** Records a person who
  does not exist (ADR 0042); the feedback of small installations was that this is the case
  they cannot meet.
- **A separate setting for confidential data.** Refused by E-18: `approvals.four_eyes` is the
  only four-eyes setting of the platform; profile `kritis` already fixes it on.
- **Approve alone, but notify the operations address.** Adds mail without a second person;
  the audit row already records the self-approval.

## References

- ADR 0042 (the requester approves a write pairing while four eyes is off)
- ADR 0034 (second host account approves as root)
- Fidonis/papaia#808
- README, `papaia-ctl settings`, `pairing`, `paperless-gate`, `addon chat`

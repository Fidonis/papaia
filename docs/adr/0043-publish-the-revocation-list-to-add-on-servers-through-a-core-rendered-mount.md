---
adr: 0043
title: Publish the signed revocation list to add-on servers through a core-rendered read-only mount
status: Proposed
date: 2026-12-14
deciders:
  - WilhelmSebastian
tags:
  - addons
  - identity
  - lifecycle
  - revocation
  - security
supersedes: null
superseded_by: null
---

# 0043. Publish the signed revocation list to add-on servers through a core-rendered read-only mount

## Context

Every server of a module checks each token with the kit's check chain (papaia-kit
`contract/authz.md`). Step 5 refuses a token of a deactivated person, or any token issued
before `global_since`, with `identity_revoked` before the token expires. The chain takes the
list from a source function passed as `revocations`; with `None` the step is disabled, which
the kit allows only until a loader exists and never in production.

`papaia-lifecycle` writes the list (docs/lifecycle.md, "The revocation list") to the volume
`papaia-security-state`: `revocations.json`, its Ed25519 signature `revocations.json.sig` and
the public key `revocations.pub.pem`. It issues the list again every 15 s with a new `seq`
and `issued_at`, writes the list before the signature, and makes a new signing key after a
restore. Doctor fails a module whose list is older than 300 s (`revocations_age`). The same
volume holds the core start gate's lease `startgate.json`, which the check service
`papaia-startgate-check` reads.

Core modules mount the volume read-only. The add-on contract (`ADDON_API`) offers an add-on
no way to reach it: the volume belongs to the core's compose project, no manifest key names
it, and no catalog add-on mounts it. Add-on servers that run the kit's chain, such as
`espocrm-mcp-rbac` (ADR 0041, proposed in Fidonis/papaia#715), therefore run with step 5
disabled: a person the lifecycle has deactivated keeps reaching an add-on until her token
expires.

The core already renders read-only mounts into add-on services: the erasure journal of a
module (`overrides/addons/docker-compose.<name>-erasure-journal.override.yml`, README,
"Each module reaches its own journal alone"), with a compatibility gate that refuses an
add-on mounting it on its own. The azp allow lists taught that a file replaced by rename is
mounted as a folder, never as a file.

## Decision

1. **A revocations-only volume.** `papaia-lifecycle` publishes the same three files, byte
   for byte and in the same order (list, then signature), also into a second volume,
   `papaia-revocations`, with the fixed name `${PAPAIA_PROJECT:-papaia}-revocations` so that
   another compose project can name it. It holds nothing else. `papaia-security-state`
   stays as it is for the core modules and the start gate. Only `papaia-lifecycle` mounts
   the new volume read-write.

2. **An add-on declares the services that read it.** A new top-level manifest key
   `revocations:` lists the compose services of the add-on that run the kit's chain (at
   most 8, each a service of the add-on's own compose file). It is part of the next
   additive contract generation of `ADDON_API`; the number is assigned when the change
   lands. The compatibility gate refuses an add-on that names a service it does not have,
   and an add-on whose own compose file mounts `papaia-security-state` or
   `papaia-revocations`, even with `--force`.

3. **The core renders the mount.** While the `lifecycle` profile is on, the render writes
   `overrides/addons/docker-compose.<name>-revocations.override.yml`: the volume
   `papaia-revocations` as external, mounted read-only at `/var/lib/papaia-security-state`
   (the path the core modules use) into each declared service, and
   `PAPAIA_REVOCATIONS_DIR` set to that path. `addon start` applies it like the other add-on
   overrides. Each write and removal of the override is one `papaia.audit/1` row without
   content. Doctor reports any container but `papaia-lifecycle` that mounts the volume
   read-write. With the profile off, no list exists for any module; the override is removed
   and the declared services start without the folder, as the core modules do.

4. **Placement.** The volume exists on the node of `papaia-lifecycle`. In a distributed
   installation an add-on that declares `revocations:` is placeable only on that node; the
   compatibility gate says so. Carrying the list to other nodes is a later decision.

5. **The kit loads and checks it.** The kit gets the file loader that `authz.md` names as
   missing: it reads the folder, verifies the signature against the key in the folder,
   keeps the previous list when a pair does not verify, reloads at least every 15 s and
   reports `revocations_age_seconds` under `/metrics`. Add-on servers pass it as
   `revocations` and never `None`. Doctor's `revocations_age` probe covers the declared
   services of active add-ons as it covers the core modules.

6. **Conformance.** The kit's conformance suite checks that a server whose entry admits
   persons runs step 5 with a loaded list, and the core's add-on check warns for an add-on
   with such an entry that declares no `revocations:`.

## Consequences

- **Positive**: A deactivated person, or every token before `global_since`, is refused by
  add-on servers within the reload interval, as by the core modules. The kit's chain runs
  complete in add-ons without hand-made mounts.
- **Positive**: Add-ons see the revocation list and nothing else of the core's security
  state; `startgate.json` and any later file of `papaia-security-state` stay out of reach.
- **Negative**: The list names the `sub` of deactivated and deleted persons with the reason
  for up to 366 days; every declared add-on service now sees it. The ids are opaque and
  appear in the tokens the service receives anyway; the records of processing of the
  lifecycle name add-on servers as recipients.
- **Negative**: The signing key comes from the same read-only folder as the list, so the
  signature protects against a torn read and against any writer but `papaia-lifecycle`
  only as far as the volume stays read-only for every other container. After a restore
  the loader takes the new key from the folder.
- **Negative**: An add-on that declares `revocations:` is bound to the node of the lifecycle
  in a distributed installation.
- **Neutral**: Changes outside this repository: the kit's loader and conformance check
  (papaia-kit), `revocations:` and the loader in `espocrm-mcp-rbac` and in every other
  tool server of the catalog that adopts the chain, and a raised `requires.addon_api` in
  their add-ons. An add-on that does not declare the key behaves
  as before.

## Alternatives considered

- **Mount `papaia-security-state` itself** (the proposal of the issue): no second volume,
  but add-ons would see the start gate's lease and every file the core adds there later,
  and their mounts would depend on the core's internal layout. Rejected.
- **A copy written by the render** into the configuration folder: the render runs at
  `start` and `addon` commands, the list is issued every 15 s and doctor fails it after
  300 s. Rejected.
- **A copy per add-on written by the lifecycle**: one write per add-on every 15 s for the
  same bytes; a list filtered per add-on is not possible, since the lifecycle does not know
  which persons an add-on serves. Rejected.
- **A pull endpoint at `papaia-lifecycle`**: every add-on would need a network path to a
  service that today reaches only Keycloak on an internal network, an HTTP server in the
  security service, and a new failure mode when it is down. Rejected.
- **Push to every add-on**: an endpoint in every add-on, delivery state per add-on and a
  silent stale list when a push fails. Rejected.
- **Token introspection at the identity provider per request**: one round trip per tool
  call and a hard dependency of every add-on on Keycloak; the kit's chain is designed to
  check offline. Rejected.

## References

- Fidonis/papaia#712
- papaia-kit `contract/authz.md` (check chain step 5, "Revocation list")
- [docs/lifecycle.md](../lifecycle.md), "The revocation list"
- README, "Each module reaches its own journal alone" (erasure journal override)
- ADR 0041, proposed in Fidonis/papaia#715 (the espocrm add-on and its tool server)
- `src/infra/lifecycle/docker-compose.yml`, `tools/lib/doctor.py` (`revocations_age`)

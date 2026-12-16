---
adr: 0045
title: Give the personal area of a module an audience of its own instead of sharing the audience of its tools
status: Proposed
date: 2026-12-14
deciders:
  - WilhelmSebastian
tags:
  - me
  - identity
  - realm-sync
  - addons
supersedes: null
superseded_by: null
---

# 0045. Give the personal area of a module an audience of its own instead of sharing the audience of its tools

## Context

An `exposes` entry of kind `me` is the module API that Mein Bereich calls with a person's
token. Its `identity` is exactly `[person]` (papaia-kit `contract/exposes.md`), and the realm
sync makes its audience person-only (`tools/lib/realm_sync.py`, `PERSON_ONLY_AUDIENCES` and
`kind == "me"`): per such audience the identity provider refuses `client_credentials` and
any exchange without `sid`. Both the realm's policies and the azp allow lists
(`security/addon-azp/<audience>/`) work per audience, not per route.

The suite modules already separate the two: Flow serves its tools under `papaia-flow-use`
and its personal area under `papaia-flow-me`, Studio and the workplace use
`papaia-studio-me` and `papaia-work-me`. A server that serves two audiences mounts two allow
list folders (`docs/architecture.md`, "azp allow lists of the add-on servers").

Add-ons have no such form. The `espocrm` add-on (Fidonis/papaia-addons#163) serves its
personal area from its tool server `espocrm-mcp` under the tools' audience `mcp-espocrm`,
which persons, Flow's engine and its service accounts reach. A `kind: me` entry on
`mcp-espocrm` would make that audience person-only and lock the service accounts out, so
the add-on stays on personal-area contract version 1. The naming register
(papaia-kit `contract/names.md`) knows `mcp-<system>` for MCP servers and
`papaia-<module>[-<surface>]` for modules, but no form for an add-on's personal area.

## Decision

1. **One audience per personal area.** The audience of an `exposes` entry of kind `me` is
   used by no other entry of any module. The realm sync refuses an installation in which a
   `kind: me` entry shares its audience with another entry and names both entries,
   instead of turning the shared audience person-only.

2. **A name form for add-ons.** The register gets the form `mcp-<system>-me` for the
   personal-area audience of an add-on whose tools are `mcp-<system>`, owned by the same
   repository, with a bearer-only resource client of the same name. Modules keep
   `papaia-<module>-me`. The first entry is `mcp-espocrm-me`.

3. **The same service may serve both.** The tool server may serve the personal area on its
   own port or base path. It runs one check chain per audience, binds the routes of the
   personal area to the `kind: me` audience and every other route to the tools' audience,
   and mounts both allow list folders. A token for one audience is refused on the routes of
   the other by the chain's audience step, without a route check of the server's own.

4. **Me reaches it through its own pairing.** The allow list of the personal-area audience
   releases only `papaia-me`, through a pairing `papaia-me -> <module>-me` like
   `papaia-me -> papaia-work-me`; the tools' audience keeps its own pairings for the
   workplace, Flow and service accounts. Each list holds only the clients of its audience.

5. **Gated by a generation.** The refusal of a shared audience and the new name form are
   part of the next additive contract generation of `ADDON_API` (the number is assigned
   when it lands); `ADDON_API` documents the rule beside `exposes`.

## Consequences

- **Positive**: An add-on can declare a version 2 personal area without making its tools
  person-only. The identity provider keeps enforcing persons-only for the personal area,
  and service accounts keep reaching the tools.
- **Positive**: `papaia-me` is not released for the tools, and Flow's engine is not
  released for the personal area; the separation sits in the realm and in the chain, not
  in a route table of each server.
- **Negative**: One more audience, client and exchange scope per add-on with a personal
  area, and one more pairing for the operator to confirm.
- **Negative**: An installation that already shares an audience between a `kind: me` entry
  and other entries fails the realm sync after the upgrade until the add-on moves to its
  own audience. No catalog add-on declares a `kind: me` entry today, and the suite
  modules and the core's workplace already use `papaia-<module>-me`.
- **Neutral**: Changes outside this repository: the name form and `mcp-espocrm-me` in the
  kit's register and `contract/names.md`; `espocrm-mcp-rbac` serves the personal area
  under the new audience with a second chain; the `espocrm` add-on switches
  `personal_settings:` to version 2 with a `kind: me` entry. Migration of an installation:
  confirm the pairing `papaia-me -> mcp-espocrm-me`, revoke `papaia-me -> mcp-espocrm`,
  run `start`. Version 1 declarations keep working unchanged.

## Alternatives considered

- **Keep one audience and let the server guard the personal-area routes** (first proposal
  of the issue): the audience stays open for service accounts, so the realm no longer
  enforces persons-only for the personal area; the allow list releases `papaia-me` for the
  tools and Flow's engine for the personal area, and each server's own route check becomes
  the only guard. Rejected.
- **Allow lists per route in the kit's chain**: a second axis in the chain and in every
  allow list for a separation the audience already gives. Rejected.
- **Stay on version 1 for add-ons**: no data categories, erasure endpoints or request
  receipts for add-on data in Mein Bereich. Rejected.

## References

- Fidonis/papaia#714
- papaia-kit `contract/exposes.md` (kind `me`, `identity`), `contract/me-contract.md`,
  `contract/names.md`
- `tools/lib/realm_sync.py` (`PERSON_ONLY_AUDIENCES`, person-only audiences),
  `tools/lib/addon_azp.py`
- [ADR 0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md) (Mein
  Bereich)
- Fidonis/papaia-addons#163 (personal area of the espocrm add-on); ADR 0041, proposed in
  Fidonis/papaia#715

---
adr: 0060
title: Let the operator grant a service account an audience another module serves
status: Proposed
date: 2027-01-01
deciders:
  - marko-boehm
  - WilhelmSebastian
tags:
  - security
  - identity
  - add-ons
supersedes: null
superseded_by: null
---

# 0060. Let the operator grant a service account an audience another module serves

## Context

A service account reaches an audience with `client_credentials` and the scope
`aud-<audience>`, and the server of the audience admits it only when its allow list names
the account's client (`azp`, ADR 0018, `docs/architecture.md`). Which audiences an account
is assigned comes from the declarations of its own module, and two things keep a declared
account from reaching an audience it does not own:

- ADR 0049 lets a service account of an installed add-on name audiences of its own
  namespace only. `account_limits` leaves any other one out, and the install refuses the
  add-on with exit code 2 before anything is confirmed. An add-on that needs the connection
  registry (`papaia-connect`, whose entry offers `identity: [person, service]`) cannot be
  installed with an account that reaches it.
- The allow lists of an add-on's server name the clients of confirmed pairings and the
  declared reading accounts. A pairing needs a registered client with token exchange, so a
  registered service account cannot be on such a list. A module's account that should call
  an installed add-on's audience has no way in, and its own manifest cannot name that
  audience: an installed name exists only on the installations that confirmed it, and the
  realm sync refuses a declaration of a name the register does not know.

Both needs are the same decision: the operator lets one service account reach one audience
that is served for services, with stated effects.

Constraints:

- A pairing already has the right shape of decision (requested, confirmed by a second host
  account for writes, audited, revocable), but its file and reader are written for
  token-exchange clients. An older core that reads `pairings.yaml` refuses the whole file on
  a row it does not know.
- Nothing may be granted implicitly: an installation without a grant behaves as before.

## Decision

### A service grant

A service grant is (account, audience, effects) that the operator confirmed. It is stored
in `$PAPAIA_CONFIG_DIR/security/service-grants.yaml` (`papaia.service-grants/1`), beside
`pairings.yaml`, with the same trust rules (owner, no write for group or others, no link),
the same lock, the same atomic replacement and the same handling as root for a second host
account (ADR 0034). Every row has `state` (`confirmed`, `pending` or `revoked`),
`requested_by` and `confirmed_by` (host accounts), and `served_by`, the module that served
the audience when it was confirmed. A missing file grants nothing; no
migration is needed, and a core that does not know the file ignores it, so a downgrade
removes the grants' effect instead of breaking the sync.

What may be granted, checked when a grant is recorded and again by every realm sync. A grant
that fails the second check, or whose account or audience is gone, is inactive: the sync
names it in its output and assigns nothing for it. The file is still read, so the sync and
`revoke` run, also after a later release refused its audience or removed the name. A row
whose account is no longer registered is kept as inactive, as one whose audience is gone is:
this is what happens to a platform account that is renamed. While another module serves the
audience than the one in `served_by`, the grant is inactive too; `approve` then decides it
anew.

An add-on's upgrade or rollback removes the rows of accounts the new version no longer
declares and the rows to audiences it no longer declares, except revoked ones (see
Confirmation), and names them. The automatic way back of a failed upgrade puts back what that
upgrade removed or recorded, each row only where nobody changed it since. What a step wrote is
taken from the writing calls themselves, under the lock of the grants, not from a comparison
of the file read outside it, so a revoke another operator made while the step ran is not
taken for the step's own change, and a revoke of a row the step wrote is not deleted. A step
that is interrupted between the names and the grants puts back both, as one that fails does. The uninstall
removes the rows of every account the add-on may declare, those of the platform register too,
and those to what it served.

- the account is a registered service account (platform register or installation register);
- the audience is registered, is served by an installed module or a core profile, and its
  `exposes` entry lists `service` in `identity` and is not a personal area (`kind: me`);
- the audience exchanges no tokens, is not paired by the sync itself (`papaia-audit`), has no
  path of its own for accounts (the reading accounts of `mcp-qdrant`; `papaia-people`, which
  `addon members allow` confirms; `mcp-paperless`, whose accounts `paperless-gate approve`
  admits), is not person-only and is not a control-plane audience;
- an audience served by the core (a module of a core profile) is grantable only if it is
  named in a short list in the code (`CORE_GRANTABLE_AUDIENCES`: `papaia-connect`,
  `papaia-prefs`); every other audience of the core is refused, also one a later release
  gives `service`, until somebody decides to add it. The audience of an installed add-on needs
  no entry;
- the effects are letters of `rwdx` that the operations of the audience's entries declare
  (`read`: `r`, `write`: `w`, `delete`: `d`, `check`: `x`). An operation with the effect
  `send` cannot be released through a pairing either, so it is not grantable.

Which audiences this makes grantable with the entries the core ships today: `papaia-connect`
(`r`, `w`, `d`) and `papaia-prefs` (`r`); an add-on's audience with `service` in `identity`
once it is installed.

`papaia-manager-api` (`w`, `put_document`) lists `service` too, but it is the control plane
of the platform and is refused with a message of its own: it is the only
`CONTROL_PLANE_AUDIENCES` entry. The callers of the manager's routes come from the manager's
own list (`security/manager-api/`), which the core writes from its own pairings. Should
another audience of that kind appear, it is added to that list; a routine confirmation is not
enough for a route that changes the platform.

`mcp-firecrawl` (`service` only) is the tool server of a core profile without a module. No
use of a grant exists for it today, so it is not on the list, and no offer exists that the
grant could check.

### Confirmation

`papaia-ctl service-grant approve --account=A --audience=X --effects=r` shows the account,
the audience, the module that serves it and the effects the server declares, with a hash of
that statement; for `papaia-connect` the statement also says that a client of the registry
receives stored credentials, which the effect letters do not limit. What is recorded is what
was shown: a row or a serving module that changed meanwhile refuses the decision. It records
the grant only after the operator confirms the hash: a yes on a
terminal, or `--accept-grant=<hash>`; without either it stops with exit code 4 and prints the
command. `-y` never confirms. A grant with `w` or `d` is confirmed like a write pairing
(ADR 0042, ADR 0047): another host account than the one that asked confirms it, or the one
that asked while `approvals.four_eyes` is off; a self-approval counts again only while the
setting is off.

`revoke` revokes a grant in any state and keeps its row as `revoked`. A revoked row grants
nothing and is remembered for the add-on and the audience, not for the account's name: an
add-on that asks for that audience again at an upgrade or rollback, under the same or another
account name, is not granted it, because the confirmation of its names decides nothing about a
grant the operator revoked; only `service-grant approve`, with its own hash confirmation and
second person for a write, grants it again. The row carries the add-on (`module`) from the moment it is recorded, taken from
the owner of the account in the installation register; `revoke` fills it when it is missing and
the account is still registered. Where neither is possible the memory stays with (account,
audience). An upgrade or rollback keeps revoked rows; the
uninstall of the add-on whose account it is removes them (a fresh install then shows the
request anew). The uninstall of the serving add-on keeps the revoked rows of others. `list`
shows all rows.

Every recording, approval, narrowing (fewer effects, as with a pairing), revocation, removal
and refused attempt is one `papaia.audit/1` row, event `exchange_right_changed`, kind
`service-grant`.

### What a confirmed grant does

One source decides: a grant the realm sync plans as active (`plan.service_grants`, after
every check above) produces all four results below, and a grant that is not active (waiting,
revoked, inactive) produces none of them.

- An account is released for no more than the effects it declares now, whatever the recorded
  grant holds: an add-on's account by its manifest, a module's account of the platform
  register by the declaration of that account (a grant of `rw` to an account that declares
  `read` releases `r`). A version that declares fewer is narrowed by the plan, not by changing
  the row, so the way back stays open. Where that leaves no effect at all, the grant is
  inactive: no scope is assigned and the sync names it, rather than assigning a scope that
  releases nothing. `service-grant list` shows what the plan releases next to what is
  recorded ("confirmed; effective r", or "effective none, inactive"), so a grant put back by a
  way back does not look active where the plan releases nothing.
- The realm sync gives the account's client the exchange scope of the audience
  (`aud-<audience>`, taken from the register, never built from strings), as for an audience
  the account declares itself. For an add-on's account that names the audience itself, the
  grant is what lets it through `account_limits`; without an active grant the audience is
  taken off the account again.
- The allow list of the audience (`security/addon-azp/<audience>/azp-allowlist.json`) names
  the account with the effects of the grant.
- The `azp` of the audience's entry in the platform catalog names the account.
- For `papaia-connect` the registry's `CONNECT_SERVICE_CLIENTS` lists the account, as
  `<account>=<service>`. The registry accepts an account only for the service of its own
  module, so the core derives the service from a declared field: the module that owns the
  account's row in the installation register for an add-on's account (`svc-acme-sync` of the
  add-on `acme` is the service `acme`), and the owner of a platform account without the
  prefix `papaia-` (`svc-rag-ingest`, owner `papaia-rag`, is `rag`). An account with neither
  is not listed. The registry takes a service client for the whole service and has no effects
  of its own to set: a read grant on the registry gives the account what the registry allows a
  client of that service, which includes stored credentials sealed for the call. The effects
  of the grant limit the allow lists, not the registry. The override is written again by
  `start`. The registry reads the names of the add-ons at each start and does not start with
  a client they no longer list, so the add-on commands that remove names recreate a running
  registry from the override (on one host), and otherwise say to run `start`. An installation
  that cannot be planned is not read as "nobody is granted": the override stays as it was and
  the command says so as an error, since a registry recreated without its service clients
  would refuse every service that was let in. So that a client whose grant is gone does not
  stay in the override for as long as that lasts, `service-grant revoke` takes that account's
  client out of the override itself, from the grants alone, and so do the add-on commands that
  remove a grant. A way back that restores such a grant lists the client again. A run as root
  does the same: the new file belongs to the owner of the configuration directory, whether
  that is root or the account a second host account runs `sudo` against.

A revocation, like any change of a grant, takes effect with the next `realm sync` (`start`
runs it): the client loses the scope and the allow list the entry then. A token the account
already holds stays valid for the lifetime of an access token (`accessTokenLifespan`, up to
240 s). The catalog's `azp` is rendered by the command that made the change, except when it
ran as root (`sudo`, the second person's run), which leaves it to the next `start` or
`realm sync`; a new service client reaches the registry's override with `start`, while one
whose grant is gone leaves it at once (above). `papaia-ctl start` makes all of it effective
now.

### Where the request comes from

- **A module's registered account** reaches an add-on's audience only through the operator
  command. The module's manifest does not name the audience, so the realm sync on an
  installation without the add-on stays as it is.
- **The account of an installed add-on** may name a foreign audience in its manifest, as
  `audiences`. The install, upgrade and rollback no longer refuse it when the audience can be
  granted, and list it with the names: "service grants asked for", with the module that serves
  the audience and the effects it declares. The hash of the names covers the account's
  declaration (its audiences and effects); it does not cover what the serving module
  declares, which is read when the grant is recorded and again by every sync, and the text
  says so. The confirmation of the names (`--accept-names=<hash>`, ADR 0049) records the
  grants as `approve` does, with the effects of the account's declared `effects`. A write
  waits for a second person while `approvals.four_eyes` is on, and the command names the
  approval that is left. Every other foreign audience stays refused with exit code 2.
- Only a confirmation given in that run records a grant, and only a grant the operator did
  not revoke: a revoked row stays revoked (see Confirmation) and the command says so. The
  names of the version and its grants are recorded together: where a grant cannot be
  recorded, neither stays, and the next run asks again.
- What cannot be recorded is found before anything is: a request for more effects than the
  recorded grant holds (for example `r` to `rw`) stops the command with the names of the new
  version not recorded. After the operator revoked the grant the command goes through, records
  nothing for that request (the grant is revoked) and names the `service-grant approve` that
  grants the wider effects. Requests are checked first and recorded after.
- Such a grant counts only while the manifest of the add-on still names the audience.

### Where this differs from ADR 0049

The sentence "A service account of an add-on holds roles of its own module and `prefs-read`
only and names audiences of its own namespace" now reads: and names audiences of its own
namespace, and foreign ones only through a confirmed service grant. Roles, realm-management
roles, token exchange and every other limit of 0049 stay.

## Consequences

- **Positive**: one mechanism serves an add-on that needs a core audience and a module that
  calls an add-on, with the confirmation, four-eyes rule and audit the operator knows from
  pairings. Without a grant nothing changes: the plan, the allow lists and the override are
  as before, and tests pin that.
- **Negative**: a second state file beside `pairings.yaml`; an operator who edits it by
  hand can grant without a second person, as with `pairings.yaml` (ADR 0034). The registry
  takes the account as a client of its own module's service; what the registry lets that
  client do beyond reading is its own rule.
- **Neutral**: `doctor` compares the pairings of the suite's bill of materials with the recorded ones; a grant has no such list, so `doctor` shows none and `service-grant list` is the view.
- **Neutral**: a grant to an audience whose add-on is gone stays recorded and inactive until
  `service-grant revoke` revokes it or the uninstall of the add-on removes it.

## Alternatives considered

- **A row in `pairings.yaml` with the account as client**: the reader demands a client with
  token exchange, and an older core would refuse the whole file on the new row.
- **Let the registers list the audience for the module's account**: every publisher would
  wait for a kit and core release, and an installed name would break the sync where the add-on
  is not installed.
- **Accept a foreign audience in the manifest without confirmation**: an add-on could reach
  any service audience of the installation by declaring it.
- **Confirm by the names' hash only, also for the operator command**: the hash of an add-on
  does not cover the module that serves the audience and what it declares, which the grant
  depends on.

## References

- ADR 0018 (identity), ADR 0034 (second account as root), ADR 0040, ADR 0042, ADR 0047
  (approvals), ADR 0049 (names of add-ons), ADR 0021 (connection registry)

---
adr: 0038
title: Open the identity provider's admin console at the edge only for a short, recorded window
status: Proposed
date: 2026-12-10
deciders:
  - marko-boehm
tags:
  - keycloak
  - security
  - edge
  - papaia-ctl
  - manager
supersedes: null
superseded_by: null
---

# 0038. Open the identity provider's admin console at the edge only for a short, recorded window

## Context

Since only the edge publishes ports (BE-06), the proxy host of `auth.<domain>` answers every
path below `/admin` with 403 (`IDP_ADMIN_BLOCK` in `tools/lib/npm_provision.py`). Each
`start` and `npm-provision` writes the block again: the advanced configuration of that host is
one of the fields setup owns and corrects (`IDP_OWNED_FIELDS`). The admin steps of papaia-ctl
reach the admin API on the stack network (`tools/lib/keycloak_admin_path.py`), and
papaia-manager manages accounts and roles with the signed-in account's own token
([ADR 0006](0006-manage-accounts-with-the-signed-in-users-token.md)).

That covers the routine work. It leaves a person no way to open Keycloak's admin console on
an installation behind the bundled proxy, for what the Users page does not offer: realm
settings, clients, authentication flows, identity providers, events.

- Direct port access publishes Keycloak's port, but it is a development mode, turns the
  bundled proxy off and is refused while `me-web`, a module with delegation or a service that
  takes a person's identity from a request header is part of the installation
  (`tools/lib/direct_ports.py`).
- A forward on the stack network does not help: Keycloak's frontend URL is fixed to
  `KC_HOSTNAME`, also for requests with another `Host` or `X-Forwarded-Host`, so the console
  sends the browser back to `auth.<domain>/admin/`, where the edge refuses it.
- What remains is removing the block in the NPM UI by hand. Nothing records it, nobody sees
  that the host is open, and the next `start` closes it again without a word.

The quick-start list of the README still named `https://auth.papaia.localhost/admin/` as the
address of the admin console, which the edge refuses since BE-06.

## Decision

**A window, not a switch.** The admin console is opened for one window with an end time,
never permanently. While no window is open, the proxy host keeps `IDP_ADMIN_BLOCK` unchanged.

**The core owns the window.** `papaia-ctl keycloak-console` (`tools/lib/idp_console.py`) has
three verbs:

- `open --minutes=N --reason=TEXT [--requested-by=SUB]` writes the window to
  `$PAPAIA_CONFIG_DIR/infra/keycloak/console-window.json` (mode 0600: end and start in
  seconds since the epoch, person, reason, correlation id) and then corrects the identity
  provider's proxy host with the fields setup owns. An open window is replaced: the new end
  counts from now, with the new reason. When the host cannot be corrected, the file is
  removed again and the command fails, so no window is recorded that the proxy does not
  serve.
- `close` removes the file and corrects the host again.
- `status` prints whether windows are allowed, the maximum and the window as JSON, and
  writes nothing.

`core_host_body` derives the advanced configuration of the identity provider's host from
that file. Without a window it is `IDP_ADMIN_BLOCK` as before. With an open window it is a
block that forwards `/admin` like every other path until the end time and answers 403 from
then on. `start` and `npm-provision` therefore keep a running window and remove an expired
one, and the field still has one writer.

**The proxy enforces the end.** The block carries the end time and the proxy checks it on
every request: the bundled image is OpenResty with `ngx_lua`, and a server-level
`access_by_lua_block` compares `ngx.time()` with it and matches `^/admin(/|$)` on the decoded,
normalised URI (`ngx.var.uri`), the same URI the 403 block's `location` matches. The window
closes at its end even when nobody runs `close`, the configuration is never corrected and
papaia-manager is stopped. Checked against the proxy image of the stack before this record
was accepted: during the window `/admin`, `/admin/`, `/admin/master/console/`, `/x/../admin/`
and `/%61dmin/` are forwarded; after the end the same paths answer 403, while `/adminx` and
`/realms/papaia/` are forwarded as before.

**Off unless the operator allows it.** `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` in the root
`.env` caps the length of a window; its default `0` makes `open` refuse, so an installation
has no window until its operator sets a maximum (upper bound 120). Setting it back to `0`
removes a running window at the next `start`. `open` also refuses (exit code 2, with the
reason):

- under the security profile `kritis`: a new row of the table in
  `tools/lib/security_profile.py` and docs/configuration.md
  ([ADR 0022](0022-one-security-profile-for-the-whole-installation.md));
- with an identity provider other than the bundled Keycloak, and with a
  `REVERSE_PROXY_PROVIDER` other than the bundled proxy: an external proxy must not route
  `/admin` (README, "External reverse proxy"), and with direct port access the port is
  published already;
- on a distributed installation, in this first version.

**Every step is recorded.** Each `open`, `close` and refusal, and the removal of an expired,
unreadable or no longer allowed window by `start` or `npm-provision`, writes one
`papaia.audit/1` row (event `idp_console_window`, operation `keycloak-console.<action>`:
person, reason, end time, correlation id) to `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`.
`doctor` gets the check `idp_console`: `pass` without an open window, `warn` while one is
open (end time, person, reason) and for a record that cannot be read or is no longer
allowed, `skip` where the installation has no windows.

**papaia-manager offers the switch.** A tab of the Users page shows the window (open until,
by whom, why) and offers Open (length up to the maximum, reason required) and Close.

- It is reserved to the identity administrator role and the CSRF check; Open also needs a
  fresh sign-in (step-up, 300 s), Close does not, since it only takes access away. The
  manager passes the account as `--requested-by`. One person is enough: the window is short,
  ends by itself and is recorded; the profile that asks for a second person (`kritis`) has
  no windows at all.
- It runs the three actions through one typed call of its own (`run_idp_console` in
  `app/core/ctl.py`), not through an allowlist of free arguments. From its container the
  core reaches the NPM API on the stack network already (`NPM_API_IN_STACK`).
- Each action and each refusal is an entry of the manager's audit log as well.
- The tab says why there is no window where the core refuses windows (maximum `0`,
  `kritis`, another proxy, distributed installation) and offers no button there.

**What the window does not change.** It opens a door, not an account. Signing in to the
console stays with Keycloak: the master realm's console with the master administrator, whose
password papaia-manager never holds (ADR 0006), or the papaia realm's console
(`/admin/papaia/console/`) with a personal account and the `realm-management` rights of
`papaia-admin`. The window opens all of `/admin` in this first version; narrowing it to the
papaia realm's console needs the list of paths that console calls and is left to a later
step. The admin steps of papaia-ctl keep using the stack network.

## Consequences

- **Positive**: an operator reaches the console without editing the proxy by hand; the
  window ends by itself; every window is recorded and visible in `doctor` and the manager; an
  installation that does not set a maximum behaves exactly as before.
- **Negative**: while a window is open, the console's sign-in and the admin API answer
  everyone who reaches the edge, so a weak master password is exposed for that time. A change
  made in the console to something `realm sync` owns is overwritten by the next `start`. One
  more field of the identity provider's host depends on state outside the proxy.
- **Neutral**: behind an external proxy, and with direct port access, nothing changes.

## Alternatives considered

- **A permanent switch** (a variable that drops the block): an open admin console is
  forgotten; the point of BE-06 is lost.
- **Removing the block by hand in the NPM UI** (the workaround so far): nothing records it,
  nobody sees an open host, and the next `start` closes it without warning.
- **Direct port access**: a development mode that turns the bundled proxy off, and it is
  refused with `me-web`.
- **A second host name for the console** (Keycloak's `hostname-admin`): keeps `/admin` on
  `auth.<domain>` closed for good, but changes Keycloak's configuration and needs a
  certificate of the edge CA ([ADR 0035](0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md))
  for a host that exists for minutes. Worth a later step if the console moves off the
  sign-in host.
- **A lease from papaia-lifecycle's check service** (`auth_request`, as the start gate does):
  papaia-lifecycle is an optional profile, so most installations would have no window. To be
  revisited if a window should need a second person.
- **Closing by the manager's scheduler alone**: stays open when the manager is stopped.

## References

- `tools/lib/idp_console.py`; `tools/lib/npm_provision.py`: `IDP_ADMIN_BLOCK`,
  `IDP_OWNED_FIELDS`, `core_host_body`, `correct_idp_host`, `NPM_API_IN_STACK`
- `tools/lib/keycloak_admin_path.py`, `tools/lib/direct_ports.py`
- `tools/lib/startgate.py`: an override with reason, persons and audit row
- [ADR 0006](0006-manage-accounts-with-the-signed-in-users-token.md),
  [ADR 0022](0022-one-security-profile-for-the-whole-installation.md),
  [ADR 0033](0033-check-and-mirror-the-runner-of-the-admin-steps-and-fail-start-on-a-failed-role-sync.md),
  [ADR 0035](0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md)
- README: "Published ports", "Keycloak admin console window", "External reverse proxy"
- Fidonis/papaia#628, Fidonis/papaia-manager#259

---
adr: 0044
title: Hand Mein Bereich the CA of a personal-area entry of kind me served over https
status: Proposed
date: 2026-12-14
deciders:
  - WilhelmSebastian
tags:
  - me
  - pki
  - tls
  - addons
supersedes: null
superseded_by: null
---

# 0044. Hand Mein Bereich the CA of a personal-area entry of kind me served over https

## Context

Mein Bereich (`me-web`,
[ADR 0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md)) calls the
module API of every module that declares a personal area. It checks a module served over
https against the public CA file of exactly that module, `personal-settings/module-ca/<module>.pem`, never
against the CA of another module. The core writes that file (`tools/lib/me_area.py`,
`_https_service`, `_module_ca`) from `pki/<module>/<service>/ca.crt`, the CA the platform
PKI issued the service's certificate with, and only for a declaration of contract version 1
whose `endpoint` has the scheme `https`.

Contract version 2 (papaia-kit `contract/me-contract.md`) takes the address, base path and
audience of the module API "from the module's `exposes` entry of kind `me` and from nowhere
else"; the declaration names that entry by its id in `exposes`. The entry's `address` is
`{service, port, scheme, path}`. For such an entry the core writes no CA file, so Me cannot
verify a module that serves its personal area over TLS of the platform PKI. Only version 2
offers data categories, `erasure_endpoint` and request receipts, so add-ons stay on
version 1 for this reason alone. The `espocrm` add-on (Fidonis/papaia-addons#163) serves its
personal area from its tool server `espocrm-mcp` on port 8443 with a certificate of the
platform PKI.

The platform catalog (`platform/services.json`) also carries a `ca` per entry, but only in
the security profile `kritis` (papaia-kit `contract/platform-services.md`).

## Decision

1. **The CA follows the declared version.** For each active add-on with a valid
   `personal_settings:` declaration the core picks the service behind the personal area
   from the declaration's own version: for `api: 1` the `endpoint` (unchanged); for
   `api: 2` the `address` of the `exposes` entry the declaration names, which must be an
   entry of kind `me` of the same add-on. An `endpoint` in a version 2 declaration is
   ignored, since the contract takes the address from the entry alone; nothing else
   decides between the two.

2. **Same file, same checks.** When that address has the scheme `https`, the core writes
   `module-ca/<module>.pem` from `pki/<module>/<address.service>/ca.crt` with the checks it
   applies today: a regular file, no link, size limit, certificates only. The service name
   follows the same pattern as for version 1. Every write and removal stays one
   `papaia.audit/1` row without content (`module_ca.write`, `module_ca.delete`). The file
   name stays per module; a module has one personal-area entry.

3. **No fallback.** When the entry is https but the service has no certificate of the
   platform PKI (no `pki:` declaration for it, or no `ca.crt`), the core writes no file,
   and Me refuses to call the module. Me never falls back to the system trust store or to an
   unchecked connection. The render warns, naming the add-on and service, when the `pki:`
   block asks for no certificate of that service; a certificate that is only not issued yet
   is no warning, because the first render of an add-on runs before the PKI does.

4. **Removal and rotation.** The file is removed when the entry is no longer https, the
   declaration names no `kind: me` entry, or the add-on is inactive. A renewal or a CA
   rotation of the platform PKI rewrites `ca.crt`, and the same command copies it into the
   file (`start`, `addon start`, `addon upgrade`, `addon rollback`, `pki renew`,
   `pki rotate-ca`). A running `me-web` reads a CA once, so those commands restart it on
   one host when the file changed.

5. **Gated by a generation.** An older core writes no CA for a version 2 entry. The change
   is part of the next additive contract generation of `ADDON_API` (the number is assigned
   when it lands), so an add-on that serves a version 2 personal area over https requires
   it and is refused by an older core instead of installing an area Me cannot reach.

## Consequences

- **Positive**: Add-ons can move their personal area to contract version 2 and keep TLS of
  the platform PKI, whatever the security profile; Me trusts each module's CA for that
  module alone, as before.
- **Positive**: One rule for both versions; the source of the address is the one the
  contract names, so the core and Me cannot disagree about which service the CA belongs to.
- **Negative**: An add-on that declares an https entry without a `pki:` certificate for its
  service gets an unreachable personal area; the render warning and Me's refusal make
  that visible, nothing repairs it.
- **Neutral**: Me already looks the CA file up by module name, whatever the version; its
  support of the version 2 module API (address from the entry) is its own change in
  papaia-me. The add-ons (first `espocrm`) raise `requires.addon_api` when they switch to
  version 2. Version 1 declarations behave as before.

## Alternatives considered

- **Take the `ca` of the catalog entry**: present only under `kritis`, and Me's trust would
  depend on a second file that every module reads, not on the folder only Me mounts.
  Rejected.
- **Trust the platform CA for every module**: simpler, but drops the rule that Me trusts a
  module only with that module's CA file, and does not cover a module whose certificate
  comes from another CA the core hands out. Rejected.
- **Let the add-on ship its CA in the manifest or bundle**: the add-on would choose whom Me
  trusts. Rejected.
- **Plain http for version 2 inside the add-on network**: not allowed where internal TLS is
  required (`kritis`) and leaves the personal area unencrypted between containers.
  Rejected.

## References

- Fidonis/papaia#713
- papaia-kit `contract/me-contract.md` (version 2, `exposes`), `contract/exposes.md`
  (`address`), `contract/platform-services.md` (`ca`)
- `tools/lib/me_area.py` (`_https_service`, `_module_ca`, `registry`), `tools/lib/pki.py`
- [ADR 0019](./0019-issue-internal-tls-from-one-platform-ca.md) (platform CA)
- Fidonis/papaia-addons#163 (personal area of the espocrm add-on)

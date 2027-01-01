---
adr: 0054
title: Let the operator set exact egress hosts inside a frame the add-on declares
status: Proposed
date: 2026-12-29
deciders: []
tags:
  - security
  - add-ons
  - egress
supersedes: null
superseded_by: null
---

# 0054. Let the operator set exact egress hosts inside a frame the add-on declares

## Context

The allow list of an add-on at `papaia-egress` comes from its manifest (`networks.egress.allow`,
[docs/egress.md](../egress.md)). Beyond that the operator can only open internal address ranges
(`security/egress-internal-targets.yaml`) and, for the RAG ingester alone, add hosts through
`RAG_INGEST_EGRESS_ALLOW`.

Some add-ons reach hosts whose names depend on the installation: the tenant of a cloud service is
part of the host name (`<tenant>.sharepoint.com`, `<tenant>-my.sharepoint.com`). A manifest is
the same for every installation and cannot name them. A wildcard in the manifest would let the
add-on reach every host of the provider, including those of other tenants, which the exact-name
rule of the proxy exists to prevent.

The manifest schema of `networks.egress` is read and checked by the core (`tools/lib/egress.py`,
the generation table in `ADDON_API` and `tools/lib/compat.py`); the kit does not define it.

## Decision

1. **Frame in the manifest.** An add-on that accepts operator-set hosts declares
   `networks.egress.operator_hosts`, a list of frames. A frame is `*.` and a suffix of at least
   two labels in lower case, for example `*.sharepoint.com`. It takes in exactly one label
   below the suffix. A suffix follows the rules of an allowed host (not a single label, not
   `egress-*` or `papaia-*`, not in `.docker.internal` or `.localhost`) and is no address.
   An add-on without the key gets no operator host. A frame alone opens nothing.
2. **Exact hosts from the operator.** The operator lists hosts per add-on in
   `$PAPAIA_CONFIG_DIR/security/egress-operator-hosts.yaml` (entries `name`, `hosts`, `addons`,
   the shape of the internal targets). A host is a DNS name in lower case without a trailing
   dot: no wildcard, address, port, scheme or path, and the rules of an allowed host apply. A
   name whose last label is a number (`127.1`, `0x7f.0.0.1`) is refused as well, because a
   resolver reads it as an address; so is a frame whose suffix ends in one. The file is not
   created by the render.
3. **Port 443 only.** An operator host is allowed on port 443. A host the manifest lists
   already keeps its ports and gets 443 next to them.
4. **Checks when the configuration is applied.** The render stops, naming the file, the entry,
   the host and the add-on, when an entry is malformed, when an active add-on named in the file
   declares no frame or when a host lies outside every frame of it. A render that stops writes
   nothing: the configuration and the attachments rendered before stay in force. A host that is
   a name in `security/protected-hosts.yaml` therefore does not stop the render; it is left off
   the allow list with a warning, so the protected list reaches the proxy. `addon install`,
   `addon upgrade` and `addon rollback` refuse a version whose frames do not take in a listed
   host before anything changes. Entries of
   add-ons that are not installed or not active are checked for form and otherwise ignored, so
   an uninstall does not stop the exit of the others; a name that is not installed at all gets a
   warning, since it is most likely a typo. Like any unusable declaration, an error in the file
   or in the frame of one add-on stops the render for all add-ons until it is fixed. The check
   is not narrowed to the faulty add-on, because every other error of an egress declaration
   fails closed the same way and a half-applied list would hide the fault.
5. **Protected and internal hosts keep winning.** The render compares names only. The proxy
   decides every connection as before: protected hosts and the addresses they resolve to are
   refused, internal addresses are refused unless the operator opened a range for the add-on, and
   a name is checked against the addresses it resolves to. The one exception already existing for
   every allowed name stays: with a corporate proxy, a name that does not resolve inside the
   stack is checked by name only and passed on to the corporate proxy. Nothing changes in the proxy or in
   the configuration format `papaia.egress/1`: an operator host is one more entry of the allow
   list of its source.
6. **Contract generation 33.** The key is additive but a core without it refuses the field as
   unknown and stops the render of the exit for every add-on. `addon check` reports such a
   core as incompatible only for an add-on that lists `requires.addon_api: [33]` and no older
   generation; with `[7, 33]`, or without `requires`, the check passes and the older core stops
   the render after the install. An add-on that declares the key therefore lists `[33]` alone
   (docs/architecture.md, generation table).

## Consequences

- **Positive**: an add-on can reach exactly the hosts of one installation without a wildcard in
  the manifest; the manifest states the provider the add-on may be pointed at, the operator
  decides the instance. The proxy and its audit are unchanged.
- **Negative**: the operator edits one more file and must know the exact names. The frame is
  chosen by the add-on author: a wide frame (`*.example.org` of a provider with many tenants)
  limits the operator's mistakes, not the choice of tenant. The operator remains the authority for
  which host is reached.
- **Negative**: the render check for protected hosts is by name. A protected system that is
  listed only by address is covered by the proxy's address checks, not by the render.
- **Neutral**: no other route changes: the RAG ingester keeps `RAG_INGEST_EGRESS_ALLOW`, and
  internal ranges keep their own file.

## Alternatives considered

- **Wildcards in the manifest allow list.** Rejected: one add-on would reach every host under the
  suffix, including those of other tenants, and the proxy's exact-name rule would be gone.
- **Operator hosts without any manifest declaration.** Rejected: any add-on could then be given a
  route to any host by an entry, and a typo in the add-on name would grant it to another
  add-on. The frame ties the route to what the add-on is built to reach.
- **An environment variable per add-on, like `RAG_INGEST_EGRESS_ALLOW`.** Rejected: add-on names
  contain hyphens, one variable per add-on does not scale, and a file with the shape of the
  other operator lists is validated the same way.
- **Confirmation at install, like `--accept-names`.** Rejected: the hosts belong to the
  installation, not to a version of the add-on, and change without an upgrade. The file is read
  at every render instead.
- **Several ports or port ranges per operator host.** Not now: the known case needs 443 only. A
  later decision can add a field.

## References

- [docs/egress.md](../egress.md), "Operator hosts (operators)"
- [ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md), decision 20 and 23
  (`RAG_INGEST_EGRESS_ALLOW`)
- [ADR 0049](0049-confirm-and-record-the-names-an-add-on-brings-outside-the-platform-register.md)
  (confirmation of names at install)

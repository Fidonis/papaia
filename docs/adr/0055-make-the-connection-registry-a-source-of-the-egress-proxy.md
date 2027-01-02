---
adr: 0055
title: Make the connection registry a source of the egress proxy
status: Proposed
date: 2026-12-29
deciders: []
tags:
  - architecture
  - egress
  - security
supersedes: null
superseded_by: null
---

# 0055. Make the connection registry a source of the egress proxy

## Context

The registry (ADR 0021) sits on `papaia-connect-net`, which is not internal, so nothing
limits where it connects: it could bypass the proxy. It does not need the outside today, but
a registry that redeems the tokens of persons at Microsoft itself has exactly one outside
partner, the token host of the tenant. The RAG system already has the pattern: a source of
its own, an internal network shared with the proxy, and `HTTPS_PROXY` (ADR 0048).

The route of `papaia-connect-net` has one reason: the registry reads the signing keys of the
identity provider at the issuer's public address, which a container reaches through the host.
The pinned image has no setting for another address, and the redeemer of the direct connection
ignores proxy settings of the environment.

## Decision

1. While the profile `connect` runs on the host, the registry is the source `papaia-connect`
   of `papaia-egress`. Its allow list is empty, except `login.microsoftonline.com:443` while
   `CONNECT_M365_PERSONS=direct` is set in `infra/connect/.env`. That variable is a switch
   of the installation that only the core reads: it tells the core that the operator has set
   the registry to talk to Microsoft itself, and it does nothing but put that one host on the
   list. The registry's image does not read it and does not get it from the core. The core
   cannot read the targets in the registry's database, and only this path makes the registry
   itself talk to Microsoft. The operator cannot add a host (hosts the operator names for
   add-ons do not apply to this source), and a range opened for this source in
   `egress-internal-targets.yaml` is not used. The protected hosts win as for every source.
2. The registry and the proxy share the internal network `<project>-papaia-connect-egress`
   (alias `egress-papaia-connect`), written to
   `overrides/docker-compose.connect-net.override.yml` (lib/connect_network.py). The proxy
   is never put on `papaia-connect-net`: Mein Bereich and the add-ons that attach the registry
   would share the allow list.
3. `papaia-connect-net` becomes internal, and the registry gets `HTTPS_PROXY`, only where
   nothing the registry needs goes through the route: the image reads its signing keys at an
   address of the operator (the variable `CONNECT_OIDC_JWKS_URL`, the contract between the core
   and the registry and named only here; the core sets it to `OIDC_JWKS_URL`, with Keycloak
   on the network), the installation has a key address (`OIDC_JWKS_URL` is not empty), the
   bundled identity provider runs on this host, and the master key is held inside the host
   (`CONNECT_KEY_PROVIDER` is `file`, `pkcs11` or unset; any other value, `openbao` or a
   typo, leaves the route open). The core cannot know whether the registry's redeemer uses
   the proxy. It reaches Microsoft only if the registry takes an explicit proxy setting
   (today the redeemer ignores the environment's); otherwise redeeming fails closed once the
   route is closed. The image pinned today reads no key address, so the boundary holds only
   with a registry release that reads it and uses the proxy on purpose: until then there is
   the source and its list, and the network stays routed. The core says so in the
   documentation and sets no proxy settings while the route is open, as a proxy that refused
   the identity provider would stop every token check.

## Consequences

- With the setting off, the registry has an empty allow list, and no connection of the
  registry leaves through the proxy. While the route is open, that is a statement about the
  proxy, not a boundary: the registry can still connect directly.
- The boundary is complete when a release of the registry reads the keys at an internal
  address and its redeemer uses the proxy on purpose (the redeemer ignores the environment's
  proxy settings today), and the image is pinned here. The core checks only the first.
- Known limit: an add-on that attaches the registry (`networks.attach: [connect]`) puts it on
  the add-on's own app network, which has a route out; a closed `papaia-connect-net` does not
  cover that network. Closing it would take an internal app network for such add-ons, or an
  attachment of the registry on a network of its own per add-on. Not built here.
- Closing the route changes a network: Docker cannot make an existing network internal, so
  Compose has to recreate it, and with it the registry, Mein Bereich, the manager and
  Keycloak on it at the next `start`. This is not tested without a stack; a live test belongs before the first image
  that reads a key address.
- The write-once copy of the journal (`export-journal`, started by the operator with an
  override of the registry) would also lose its route, so a remote target of it is
  unreachable while the route is closed. Not handled; it needs the target on the proxy's list
  or a copy to a local directory.
- An outside identity provider or an outside key service keeps the registry's route open.

## Alternatives considered

- **Make the network internal now.** Every token check would fail, for Mein Bereich, the
  RAG ingester and every add-on that calls the registry.
- **Allow the issuer's host on the proxy.** It would be a second host, and the issuer of a
  local installation resolves to the host's own address, which the proxy never reaches.
- **Give Keycloak the issuer's name on the internal network.** The port of the issuer is the
  edge's, not Keycloak's.
- **Read the targets from the registry's database.** The core would need a login to it.

## References

- [ADR 0021](0021-connection-registry-as-a-core-profile.md)
- [ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md)
- [docs/egress.md](../egress.md#the-connection-registry)

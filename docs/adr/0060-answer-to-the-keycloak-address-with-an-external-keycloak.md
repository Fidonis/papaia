---
adr: 0060
title: Answer to the address of the bundled Keycloak with an external Keycloak
status: Proposed
date: 2026-12-31
deciders:
  - WilhelmSebastian
tags:
  - identity
  - addons
  - security
supersedes: null
superseded_by: null
---

# 0060. Answer to the address of the bundled Keycloak with an external Keycloak

## Context

Add-ons attach `keycloak` and call `https://keycloak:8443`. Several of them have no other way:
papaia Studio's networks are internal, and papaia Flow's control service reaches the identity
provider only through a relay to `keycloak:8443`. With `AUTH_PROVIDER=external_oidc` the bundled
Keycloak does not run, nothing answers to that name, and these add-ons cannot be used, although
the external provider is often a Keycloak as well.

Trust is the second gap. The certificate behind `keycloak:8443` is the installation's own; the
one of a public issuer is a public CA's. With an external provider the core cleared the
variables an add-on lists under `local_ca_env`, which leaves the public roots of its image and
no platform CA.

## Decision

1. A core service `idp-bridge` with a profile of its own answers to `keycloak:8443`. `setup`
   derives the profile: on while the provider is external and `OIDC_ISSUER` is the https address
   of a Keycloak realm, off otherwise. The realm `master`, an IP address and a name that does not
   lead out of a container are refused.
2. The bridge is the HAProxy of the other bridges, in HTTP mode. It ends TLS with a certificate
   of the platform PKI for the name `keycloak` and opens TLS to the issuer's host with its name
   as SNI and `Host`, checked against the public roots of the image and the installation's trust
   bundle.
3. It passes `/realms/<realm>` and `/admin/realms/<realm>` of the one realm and refuses every
   other path, and every path that another server could read differently (dot and empty
   segments, matrix parameters, encoded slashes, dots and percent signs). The administration API
   is included because Flow reads persons and groups there; the provider judges the token.
4. It removes every header that names a client address or a client certificate and adds none.
   The provider sees the address of the installation.
5. `networks.attach: [keycloak]` of an add-on joins the bridge under the alias `keycloak`. In a
   distributed installation the bridge is a service of the catalogue, and the connections to
   Keycloak in the edge table lead to it.
6. An add-on that attaches `keycloak` gets `certs/trust/idp-ca.pem` wherever it names the local
   CA: the trust bundle of the installation followed by the public roots of the host. It then
   trusts both addresses, whichever it calls. Other add-ons keep the cleared variables. Without
   public roots on the host the variables are cleared as before, and `doctor` says so.
7. Such an add-on is offered the provider's token and key addresses at the bridge when it takes
   them from the core. The core's own services keep calling the issuer at its public address and
   trust the same file, since their images know no company CA.

## Consequences

- **Positive**: add-ons work with an external Keycloak without a change of their own, on one
  host and on several. An installation with the bundled Keycloak renders as before.
- **Negative**: the bridge is one more hop with a certificate read at start; after a renewal it
  has to be restarted. It reaches the provider directly from `papaia-net`, not through
  `papaia-egress`, because HAProxy opens no tunnel through a proxy; an installation whose only
  way out is a corporate proxy cannot use it.
- **Negative**: the public roots an add-on trusts are the host's, not its image's. A root the
  host's administrator added counts for these add-ons too.
- **Neutral**: clients, roles and scopes in the external realm are not the bridge's concern. An
  add-on that names the realm `papaia` in its settings needs the external realm's name there.
- **Neutral**: a provider that is no Keycloak gets nothing new.

## Alternatives considered

- **Pass the TCP stream through** — the provider's certificate does not name `keycloak`, and the
  other realms of the provider would be reachable.
- **Give add-ons the public issuer address and a route out** — it takes a change in every
  module, and gives up the isolation of their networks.
- **Only the platform CA for these add-ons** — it breaks one that attaches `keycloak` and is
  configured with the public address, such as n8n's sign-in gate.
- **Write the combined CAs to `certs/local-ca.crt`** — other parts of the core take that file for
  the bundled Keycloak's CA and act on its presence.
- **Take the public roots from a container image** — pinned by digest, but it needs Docker at
  render time and a second place to update them.

## References

- [ADR 0010](0010-connect-nodes-through-ssh-and-an-mtls-link.md),
  [ADR 0019](0019-issue-internal-tls-from-one-platform-ca.md),
  [ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md) (decisions 14 and
  16, the other TLS bridges)

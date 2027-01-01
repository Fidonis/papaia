---
adr: 0061
title: Give a service grant a network of its own between a module's component and the add-on's service
status: Proposed
date: 2027-01-01
deciders:
  - marko-boehm
  - WilhelmSebastian
tags:
  - security
  - add-ons
  - network
supersedes: null
superseded_by: null
---

# 0061. Give a service grant a network of its own between a module's component and the add-on's service

## Context

A service grant (ADR 0060) lets a service account of a module reach the audience an
installed add-on serves. The token is only half of it: the module has to reach the service.
A module that calls other services from one component of its own does so on an internal
network and sends a token only to `https://<one service name>`, checked against the platform
CA. An installed add-on that serves its API itself over https, with a certificate from the
platform PKI, is on no network that component can reach.

The first idea was to join the add-on's service to the module's existing link network, where
the core already puts its TLS bridges. That segment is shared and is the wrong place:

- **Names are not unique on it.** The component calls one service name. A service of an
  add-on named like a member of the segment, or like a TLS bridge of the core, would answer
  for the same name through Docker's DNS, with a valid platform certificate, and receive
  tokens meant for the other; two add-ons with a service of the same name on the segment
  would receive each other's.
- **The module trusts the network.** The module's egress proxy recognises a caller by the
  network it arrives on. A service of an add-on on that segment would be treated like the
  module's own component and could use every destination the component is allowed.

ADR 0027 lets an add-on join a network another add-on offers through an `exposes` entry;
that does not fit either, since the module offers no address on its link network and the
join must follow a grant, not an add-on's manifest.

## Decision

While a service grant is **active in the realm sync's plan** (`plan.service_grants`, the one
source of truth of ADR 0060) for an account of module X and an audience an installed, active
add-on Y serves, the core creates **one internal network for the pair (X, Y) with exactly two
members**: the component of X that calls services, and the service of Y that serves the
audience.

- The name is derived from both module names and a digest of them
  (`${PAPAIA_PROJECT:-papaia}-link-<x>-<y>-<digest>`), cut to a length Docker takes, so two
  pairs never share a network.
- Y's override (`docker-compose.<Y>-link-<X>.override.yml`) creates the network (a plain `bridge`
  network, internal, with the driver option `com.docker.network.bridge.gateway_mode_ipv4:
  isolated` so the Docker host has no address on it, labelled `de.fidonis.papaia.link:
  <module>:<add-on>`; no fixed addresses, no range of its own; an engine older than 28.0, which
  does not accept the mode `isolated` (27.x knows the option with `nat` and `routed` only), or
  one that cannot be asked, gets the network without the option, so it is created and the
  add-on starts, and a warning says the host keeps an address) and puts Y's service on it besides the networks it
  has. The core's subnet pool gives it a block like any network an add-on's project creates
  (`PAPAIA_SUBNET_POOL`), so it cannot meet the fixed addresses of the module.
- X's override (`docker-compose.<X>-linked-<Y>.override.yml`, a file of its own, optional as
  the docking of generation 22) puts X's component on it as an external network, with its
  own networks and addresses repeated. It is not the offer override of ADR 0027 (`-offer-`),
  which holds X's `networks.join_addons` entries onto Y and nothing of the link: while the
  network does not exist yet only this file is left out, quietly, and a docking of X onto Y
  stays; an entry that lists the component is no conflict. The next `start` recreates a
  running service that lacks the network.
- The component of a module is named in the code next to the table of its paired core
  servers (`LINK_COMPONENTS`), because the module declares it in no manifest. A manifest key
  would need a contract generation and a kit schema change.
- The add-on never joins the module's shared link segment, and the module's other components
  never join the new network.

Conditions, each checked at every render. A service that does not meet one is not linked; a
warning names why and the render goes on. Anything the plan or the lookups raise is a warning
and no link too, and never stops the render or drops another override.

- **Only an https service.** Y's `exposes` entry for the audience has `address.scheme:
  https`, its compose file has the service, the service has no other container name, and Y's
  `pki:` block requests a server certificate for that service that covers its name. What the
  PKI guarantees about the name: a request names only services of Y's compose file, and
  neither such a name nor a DNS name of it is one that the core's PKI requests, the core's
  compose files, the core's catalogue or another installed module or add-on holds; DNS
  names are otherwise limited to Y's own name, names under it and names of its own services
  (docs/pki.md). The install and every issuance check it. That is why Y cannot hold a
  certificate for the name of a server the core or another module already runs; it does not
  say anything about names nobody holds yet.
- **A name of its own.** The service name of Y is refused when it equals a service of X's
  project, a name or alias of the component, a TLS bridge of the core or any service or name
  of the core's PKI requests. The bridge calls one service name; it must mean one server.
- **No grant, no network.** Without a grant file, with a grant that waits, is revoked, or
  fails its second check (effects no longer declared, audience no longer offering `service`),
  or once either side is stopped or uninstalled, the next generation writes neither override.
  The uninstall removes exactly the files the add-on owns and the module's override written
  for the link to it, and no file of another add-on.
- One Docker daemon, as every offer: a network cannot span two nodes. In a distributed
  installation a link is made only when the module and the add-on are placed on the same node;
  otherwise neither file is written and the render warns, naming both nodes, so no node
  is asked to join a network it does not have. A topology that cannot be read makes no link.
The network is internal and has two members by construction. Any Compose project on the
host that declares a network `external` by its name can join it, as for every network of the
installation today; the link does not change that.

### What leaves the network, and when

A running container keeps a network until it is recreated, so a revoked grant does not take
the add-on off the network by itself. `start` and `restore`
disconnect a running container of an add-on from every link network no override of the add-on
names any more (`gen_override.late_leaves`, run with the late joins), and `service-grant
revoke` and the uninstall say that `papaia-ctl start` makes it effective now. Until then the
token the account already holds stays valid for the lifetime of an access token (up to 240 s).

### What the add-on can newly reach

Only the component of the module, and only that component can reach it: the network has two
members and is internal. The add-on gains no route to the module's other services, its
shared segment, its egress proxy or the core. What the component accepts from it is the
component's own rule; a token the component sends to the add-on goes to the one server that
answers to the service name on this network.

### What the module and the add-on do

- The module lists the add-on's service name in the addresses its component calls directly
  (for the workflow module: `NO_PROXY`), trusts the platform CA for it, and calls
  `https://<service>:<port>` from the catalog entry. The component is not on the network
  until the core's override attaches it; no change of the module's compose file is needed.
- The add-on serves over https with a server certificate for its service name (`pki:`,
  `server.dns`), declares `address.scheme: https` and lists `service` in `identity`, and
  checks the caller's token against its allow list, which the core writes from the grant.

## Consequences

- **Positive**: a granted call reaches the service without a plain-text hop, without the
  add-on's app network and without a shared segment; a revoked grant takes the network away.
- **Negative**: one network and two override files for each linked pair; the list of modules
  with a component lives in code; the disconnect at `start` and `restore` is the only way to leave a network
  without recreating the container.
- **Neutral**: the module gets a link override from a grant without any
  `networks.join_addons` entry; the core deletes only link files that carry the marker of a
  generated override and record the very pair (`x-papaia-link: <module>:<add-on>`, a field
  Compose ignores), so a file of the operator or of an add-on called `foo-linked-bar` stays.

## Alternatives considered

- **The module's shared link network**: rejected above, for name ambiguity and the proxy's
  trust by network.
- **The add-on names the network in its manifest** (`join_addons`): the add-on would pick a
  network of another module without an operator's decision.
- **A core TLS bridge per add-on**: one more container and certificate for every granted
  audience, for a service that already speaks https.

## References

- ADR 0027 (offered networks), ADR 0048 decision 14 (TLS bridges on the module's link
  network), ADR 0060 (service grants), `docs/offered-networks.md`, `docs/pki.md`

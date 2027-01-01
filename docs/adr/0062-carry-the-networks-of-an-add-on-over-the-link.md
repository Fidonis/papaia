---
adr: 0062
title: Carry the networks of an add-on over the link to core services on other nodes
status: Proposed
date: 2026-12-31
deciders:
  - WilhelmSebastian
tags:
  - topology
  - addons
  - networking
  - security
supersedes: null
superseded_by: null
---

# 0062. Carry the networks of an add-on over the link to core services on other nodes

## Context

On one host the core services an add-on attaches join the add-on's Docker networks, and both
sides call each other there by name. A Docker network exists on one node. ADR 0009 therefore
placed an add-on on the node of every core service it attaches to, and the compatibility gate
refused every other placement.

papaia Flow, Studio, Data and Assist attach the proxy, Keycloak, the model gateway, Mein Bereich
and papaia-audit. papaia-audit and Mein Bereich run on the controller only. Those modules could
run in a distributed installation only with every one of these services on the controller, which
rules out the presets `dmz-split` and `dmz-edge`, and never on a node of their own.

What crosses between an add-on and the core, from the released manifests of the four modules:

| Joined service | Direction | Port | How it is known |
|---|---|---|---|
| Keycloak, or the bridge to an external one | add-on calls | 8443, its own TLS | the service |
| model gateway | add-on calls | 4000 | the service |
| papaia-audit | add-on calls | 8443, mutual TLS of its own | the service |
| prefs, smtp-relay, the search servers, the TLS bridges, papaia-egress | add-on calls | one each | the service |
| the proxy | calls the add-on; Studio's self-check calls 443 | per interface | `integration.nginx` |
| Mein Bereich, the workplace, the chat, the chat relay | call the add-on | per server | `exposes[].address`, the shipped chat fragment |
| the ingester | calls the event receiver | one | `events.receive.address` |
| another module on an offered network | both | per server | `exposes[].address` of each |

Back-channel sign-out goes to the public address of the module and so through the proxy.

## Decision

1. **The network is stretched, not the service moved.** On the add-on's node a *lane* joins the
   add-on's network and answers there under the names of the joined services that run elsewhere.
   On the node of such a service the network gets a *stand-in* with the same name, internal; the
   service joins it with the override it has on one host, and a lane answers there under the
   names of the add-on's containers. Neither the add-on nor the service is configured
   differently.
2. **The link between the nodes stays the one of ADR 0010.** One published port per node, mutual
   TLS with the link CA, a name per route (`<service>.<port>.<network>`) in the certificate of
   the node that answers, and a list of the nodes that may use it. The stream inside is not
   touched: Keycloak's certificate for `keycloak`, the client certificate at papaia-audit and the
   proxy's `X-Forwarded-For` arrive as they were sent.
3. **The generated overrides decide who joins what**, as on one host. A lane carries the services
   an override names, on the ports of a fixed table, and in the other direction the addresses the
   manifest declares for the services that call from that node: the interfaces for the proxy, the
   servers for Mein Bereich, the workplace and the chat, the receiver for the ingester. A
   service that joins only to call (a proxy the manifest does not attach, a paired client)
   cannot be called back.
4. **A lane is a container of its own, for one network of one add-on.** The core's gateway listens
   for every core route of its node. On a network of an add-on, each container there could use
   them. A lane has one add-on's routes for one network, so an isolated network of an add-on
   stays isolated from the other networks of the same add-on. Lanes and gateway meet on a network
   of their own. IP forwarding is off in a lane.
5. **Two services on one port need two lanes.** The modules have several services on 8080. Routes
   are spread over as few lanes as their ports allow, so the limit of the core's gateway (one
   service per port and node) does not apply to add-ons.
6. **A node gets the files its add-on mounts.** An add-on apart from its services and off the
   controller has in its node's bundle: its certificates of the platform PKI and the CA bundle,
   its audit certificate, the platform catalog, the allow lists of its audiences, the keys of its
   declared service accounts, the erasure key if it mounts it, and of `security/` the protected
   hosts alone. The node's shim makes the folders, hands a key to the numeric user the manifest
   names, and runs the containers as the node's account where the compose file says `${UID}`. A
   mount of anything else keeps the add-on on the controller.
7. **The realm sync stays where it is.** It needs every add-on, the confirmed pairings and the
   names register, and it writes allow lists and the catalog: all of that is on the controller.
   With the bundled Keycloak on another node, a module with declarations for the realm is
   refused. With Keycloak on the controller, `start` first takes over the public keys the
   module made on its node, and afterwards hands the node what the sync wrote. An external
   Keycloak is managed from the controller already.
8. **What is refused, is refused before the install**, with the reason: the placements of decision
   6 and 7, a core service without a known port, an add-on whose interfaces are not in the list
   form of `integration.nginx`, one that takes the person from a request header (Paperless), and
   one that reads the revocation list away from papaia-lifecycle (ADR 0043).
9. **An add-on beside its services changes nothing.** No lane, no file, no other byte in any
   bundle. Without `--node` an add-on goes where it went; one without a common node goes to the
   controller.

## Consequences

- **Positive**: The modules run with the presets and on a node of their own, unchanged.
- **Positive**: The firewall matrix does not grow: the same port, listed with the add-on's routes.
- **Negative**: One to three small containers more per add-on, network and node, and one hop more
  on each side. The hop between the core's gateway and a lane is inside one node and in clear,
  like every other connection between containers there.
- **Negative**: Adding or removing such an add-on changes the gateway's file on both nodes, so the
  gateways restart and cut the streams through them.
- **Negative**: The link admits a node, not an add-on. A compromised node can use every route of
  the add-ons it runs and of the services it holds, with the node's certificate.
- **Negative**: A node with such an add-on holds more: the module's private keys, its audit
  certificate and, where it mounts it, the installation's erasure key.
- **Neutral**: The called side sees the address of a lane. On one host it sees the address of the
  calling container on the same network; the modules trust the network, not one address.
- **Neutral**: The erasure journal of such an add-on lies in the backup directory of its node.

## Alternatives considered

- **Join the core's gateway to the add-ons' networks** — one container less, but its listeners for
  the core's routes would be open to every add-on container (decision 4).
- **An overlay network (Swarm, WireGuard)** — spans whole networks and every port in them, needs
  further ports between the nodes and a cluster membership or keys to manage.
- **A second instance of the small services per node** (audit, prefs) — several writers of one
  database, and the proxy and Keycloak would still be apart.
- **Publish the add-on's ports on its node** — ports without mutual TLS, and the add-on's own
  calls to the core stay unsolved.
- **Route by HTTP host name on one container** — works for plain HTTP only; under the security
  profile `kritis` the servers speak TLS.
- **Run the realm sync on both sides** — each would switch off what it does not know.

## References

- [ADR 0009](0009-place-services-on-nodes-with-a-topology-block.md),
  [ADR 0010](0010-connect-nodes-through-ssh-and-an-mtls-link.md),
  [ADR 0026](0026-isolated-add-on-networks-that-reach-only-the-model-gateway.md),
  [ADR 0027](0027-join-the-network-an-add-on-offers-instead-of-its-app-network.md),
  [ADR 0043](0043-publish-the-revocation-list-to-add-on-servers-through-a-core-rendered-mount.md),
  [ADR 0054](0054-answer-to-the-keycloak-address-with-an-external-keycloak.md)

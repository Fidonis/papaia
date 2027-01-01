---
adr: 0059
title: Run a second exit on the node of a model gateway away from the controller
status: Proposed
date: 2027-01-01
deciders: []
tags:
  - architecture
  - distributed
  - egress
  - security
supersedes: null
superseded_by: null
---

# 0059. Run a second exit on the node of a model gateway away from the controller

## Context

A route to a [declared inference host](../model-gateway.md#an-inference-host-of-your-own)
leaves through `papaia-egress`, and the model gateway reaches the exit on an internal network of
the two. In a [distributed installation](../distributed.md) the exit runs on the controller.
A gateway on another node has no way to it, so such a placement could not have the route,
although the presets `dmz-split` and `dmz-edge` put the gateway at the edge.

The gateway's node needs a way to the declared hosts and to nothing else. Two ways lead there:
an exit on that node, or the exit of the controller over the
[link between the nodes](0010-connect-nodes-through-ssh-and-an-mtls-link.md).

The exit tells its sources apart by the network a connection arrives on, not by anything the
client says. Over the link every connection would arrive from the link gateway of the
controller, and the link gateway of the other node listens on that node's shared network, which
every service of the node is on.

## Decision

**While a declared inference host is a route and the model gateway is placed away from the
controller, the gateway's node runs a `papaia-egress` of its own.** It holds for LiteLLM and
for agentgateway alike.

- It is the exit of a single host: the same image, the same Compose service and the same
  format of configuration. The gateway reaches it over an internal network of the two, under the
  name `egress-<gateway>`.
- Its configuration is a part of what `render` writes for the controller: the source of the
  gateway with its hosts and ports, the protected hosts, and the corporate proxy with its
  password file where it names a user. It holds no source of an add-on, of `papaia-audit`, of
  the RAG ingester, of the connection registry or of `papaia-lifecycle`.
- The node is also given the trust bundle, against which the gateway verifies the host.
- `egress` stays a service of the controller in the topology. The operator places the gateway;
  the projection adds the second exit and removes it with the route.
- `topology firewall` names the gateway's node as the source of the connection to the model
  server (K-20), and to the corporate proxy in front of it (K-18).
- `doctor` on the gateway's node asks the hosts: from LiteLLM, or, while LiteLLM is off, from
  the exit there as the source of agentgateway. The controller's report shows that answer.

Nothing else changes: one host, a gateway on the controller and an installation without a
declared host are rendered as before. The hosted test model stays a matter of a single host.

## Consequences

**Easier:** The presets with the gateway at the edge can use a model server of the operator's.
The guarantees are those of a single host: only the declared `host:port` pairs, never a
protected host, and no other container of the node on the gateway's way. No model request
crosses the link on its way out, and neither the link gateway nor the proxy changes.

**Harder:**

- The node of the gateway, at the edge in those presets, holds the protected hosts and, where
  the corporate proxy asks for a password, that password.
- It needs a connection of its own to the model server or to the corporate proxy. The firewall
  is opened from that node and not from the controller.
- The exit there resolves protected names with the DNS of that node. While one does not resolve
  there, it opens no private range for the gateway, so every protected name has to resolve on
  that node; a system it cannot resolve is listed by its addresses only. Addresses beside a name
  still matter where the node resolves the name differently.
- The exit blocks its own gateways and networks by itself and knows neither the LAN nor the
  public address of its node: the operator lists them as protected hosts.
- The audit lines of that exit are in the log of its container on that node.
- The node is handed a change of the declared hosts or an imported CA by `papaia-ctl start`,
  and the gateway reads an imported CA at its next start.

## Alternatives considered

- **The exit of the controller over the link.** Every service of the gateway's node could use
  the route the link gateway offers there, and the controller's exit would see that gateway
  alone as the peer. Telling sources apart would need a second proof of who asks, in the exit
  or in front of it.
- **The gateway connects to the host itself, held back by the host firewall.** Nothing in the
  stack would then limit where the gateway connects; `papaia-ctl` does not write host firewalls
  of the nodes.
- **Keep the gateway on the controller for such a route.** It gives up the DMZ placement for
  the sake of the model server.

## References

- [ADR 0010](0010-connect-nodes-through-ssh-and-an-mtls-link.md): the link between the nodes.
- [The single exit](../egress.md), [model gateway](../model-gateway.md),
  [distributed installation](../distributed.md).

# Joining the network another add-on offers

Contract generation 17 ([ADR 0027](adr/0027-join-the-network-an-add-on-offers-instead-of-its-app-network.md)).

An add-on that calls the interface of another add-on joins the network that add-on offers
for it, not its app network. The app network of an add-on carries its whole API, its
ingress and its other services; the offered network carries the service behind one of its
`exposes` entries, typically a relay.

## The key

In the consuming add-on's `papaia-app.yaml`:

```yaml
requires:
  addon_api: [17]                  # only generations from 17 on, see "Older cores"
  addons:
    - {name: papaia-flow, optional: true}
networks:
  app_network: ${PAPAIA_PROJECT:-papaia}-papaia-assist-net
  join_addons:
    - addon: papaia-flow           # from requires.addons
      services: [assist-gate]      # services of this add-on that join
      network: ${PAPAIA_PROJECT:-papaia}-papaia-flow-modules
```

The listed services join exactly `network`, next to the networks they have in the add-on's
own compose file, and never the target's `app_network`. The other services of the add-on
stay off it. `papaia-ctl` writes the join to
`overrides/addons/docker-compose.<name>-offer-<target>.override.yml` and hands it to the
add-on's compose project at `addon start`.

An entry without `network` joins the target's `app_network`, as since generation 4.

## What a target offers

The target add-on offers a network when all of this holds:

- its own `docker-compose.yml` declares the network with a `name` and `internal: true`
  (not `external`);
- the `address.service` of one of its `exposes` entries joins the network;
- the network is not its `app_network`, not its egress network and not one of its isolated
  networks.

The name follows the rule of `app_network` for the target:
`${PAPAIA_PROJECT:-papaia}-<target>-...` or its literal default `papaia-<target>-...`.

Example of the target side (papaia Flow):

```yaml
# papaia-app.yaml
exposes:
  - id: flow.runs
    address: {service: flow-module-relay, port: 8080}
    # ...

# docker-compose.yml
services:
  flow-module-relay:
    networks:
      flow-relay: {}
      flow-modules: {aliases: [papaia-flow-api]}
networks:
  flow-modules:
    name: ${PAPAIA_PROJECT:-papaia}-papaia-flow-modules
    internal: true
```

## Refusals

`papaia-ctl addon check`, `install`, `start`, `upgrade`, `rollback` and
`doctor addon_compat` refuse the consuming add-on, naming the entry
(`networks.join_addons[<i>]`), when:

- the entry has a field other than `addon`, `services` and `network`;
- `network` is empty, not scoped to the target, a core network or one of Docker's networks;
- the target's compose file does not create the network, or creates it without
  `internal: true`;
- no `exposes` entry of the target has its address on the network;
- the network is the target's `app_network`, egress network or an isolated network;
- another entry joins the same target's `app_network`;
- `requires.addon_api` names a generation below 17, or none.

These are malformed manifests: neither `--force` nor warn mode lets them through. A core
whose window ends below 17 reports the add-on `INCOMPATIBLE` and names generation 17 and
the entry.

## Older cores

A core before generation 17 does not know `network` and would read the entry as a join of
the target's app network. A manifest that uses the key therefore names only generations
from 17 on in `requires.addon_api` (for example `[17]`): the gate of an older core finds
no generation it serves and refuses the add-on as `INCOMPATIBLE`. That refusal is the
only barrier on such a core: with `--force` or in warn mode, a core older than 17 lets an
`INCOMPATIBLE` add-on through and turns the entry into a join of the target's app network.
Operators must never force a manifest that uses `network` on a core older than 17; the
current core cannot close this path for an older one.

## Absent or stopped target

- **Not installed or not active** (an optional requirement): the entry is skipped with a
  warning that names the target and the network. No override names the network; the
  add-on starts and only what the target adds is missing.
- **Active but stopped**: when the network does not exist at `addon start` (also within
  `papaia-ctl start` and `restore`), the offer override is left out with a warning, and
  the add-on starts without the join. `doctor addon_compat` reports the missing network.
  Start the target, then `papaia-ctl addon start <name>` again (see "An add-on that started
  first" for what `start` and `restore` do themselves).
- **The target stops offering the network** (after an upgrade): the render drops the join
  with a warning naming the entry; the services join nothing instead.

## Optional docking

Contract generation 22. An add-on that reaches a module only when that module is there
(the Paperless event relay sending to Flow's link receiver) docks onto the module's offered
network without making the module a requirement:

```yaml
requires:
  addon_api: [22]
networks:
  join_addons:
    - addon: papaia-flow           # no requires.addons entry needed
      services: [paperless-bridge]
      network: ${PAPAIA_PROJECT:-papaia}-papaia-flow-modules
      optional: true
```

- `optional: true` needs `network`: an add-on docks only onto a network the module
  offers, never onto its app network. The module keeps control; the rules of
  "What a target offers" apply unchanged.
- The compatibility gate does not ask for the module. An add-on with only optional
  dockings installs, starts and passes `addon check` without it, without a warning.
- The add-on starts after the modules it docks onto, so the offered network exists when
  both start together (`papaia-ctl start --addons`). Two add-ons that dock onto each other
  have no such order; `start` connects the first one afterwards (below).
- **Module not installed or not active:** the docking is left out without a word. When
  the module goes away (`addon remove`, `addon uninstall`), the next render prints a
  note that the add-on leaves the network at its next `addon start`.
- **Module installed, active and offering the network:** the render writes the offer
  override, marked `x-papaia-docking: optional`, and prints a note the first time, so
  the operator knows that the next `addon start <name>` joins the network. The listed
  services then reach the module's service on that network by its name or alias.
- **Module stopped** (the network does not exist at `addon start`): the override is
  left out with a note, and the add-on starts without it. `doctor addon_compat` does not
  report a module that is still stopped; it shows up in `container_health`.
- **Module does not offer the network** (an older module, or one that stopped offering
  it): the docking is ignored with a note at every render; the services join nothing.

An entry with `optional` is checked like every other entry otherwise: an unknown field,
a network that is not scoped to the module, a core network or a `requires.addon_api`
below 17 is a malformed manifest. A core below generation 22 refuses the add-on
(`INCOMPATIBLE` naming `networks.join_addons[<i>].optional`, or the unknown field).

## A network of its own for a service grant

A module that calls the services of other add-ons from a component of its own (the workflow
module) offers no address on a network for it, and no add-on names one in
`networks.join_addons`. Instead, while a service grant from an account of the module to an
audience an installed add-on serves is active, the core creates one internal network for the
pair with two members, the module's component and the add-on's service
([ADR 0061](adr/0061-give-a-service-grant-a-network-of-its-own-between-a-modules-component-and-the-add-ons-service.md)).
The add-on's override (`docker-compose.<add-on>-link-<module>.override.yml`) creates it as a
plain `bridge` network that is `internal` and has `gateway_mode_ipv4: isolated` (Docker Engine 28.0 or
newer; an older engine, or one that cannot be asked, creates the network without the option,
so the host keeps an address on it, and a warning says so), labelled
`de.fidonis.papaia.link: <module>:<add-on>`; the
module's override is a file of its own, optional like a docking
(`docker-compose.<module>-linked-<add-on>.override.yml`), so a missing link network never takes
a docking of the module onto the same add-on down with it.
The service must serve `https` under a name its `pki:` certificate covers, and its name must
be no name of another server of the module or the core. Without an active grant neither file
is written; `start` and `restore` disconnect a running container from a link network no
override names any more (`addon start` alone does not). The two ends share a Docker daemon: in a distributed installation a link is made only
when the module and the add-on are on the same node; for two nodes neither file is written and
a warning names both nodes.

## An add-on that started first

An add-on that comes up while the offered network is missing runs without it, although the
network may exist a moment later: the target comes up after it in the same command, or the
two dock onto each other (papaia Studio and Flow), where no order serves both.

- `papaia-ctl start` (also after `restore`, `recover-snapshot` and `upgrade`) and a scoped
  `restore --only` check the add-ons they have started. A running service that lacks an
  offered network which exists by now is recreated with `docker compose up -d --no-deps
  <service>`: only that service, nothing that is stopped, no core service. A failure only
  warns and names `papaia-ctl addon start <name>`.
- `addon start`, `addon upgrade` and `addon rollback` act on the named add-on alone. An
  add-on already running without the network this one offers is not recreated.
- `doctor addon_compat` warns about every running service of an active add-on that lacks an
  offered network which exists, optional dockings included, and names
  `papaia-ctl addon start <name>`.

Single host only: a network cannot span two nodes of a distributed installation. `start`
connects nothing there, and `doctor` sees the containers of the controller alone. A node
starts an add-on with every offer override of its bundle, also one whose network is missing
on that node, and `up` of the add-on then fails: for a module on another node, and for two
add-ons that dock onto each other while neither network exists yet.

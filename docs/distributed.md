# Running papAIa on several machines

> The distributed mode has been validated by hand on a two-node split with a firewall
> between the nodes; the [two-node validation](distributed-validation.md) describes the run that is recorded
> on its tracking issue. Mind the [limits](#limits) that hold by design.

papAIa normally runs on one host. A **distributed installation** spreads the core services
over several machines (nodes). Use it when ingress, identity and the LLM gateway have to sit on
a machine at the network edge (a DMZ) and the application and its data behind it. This guide
covers planning, setup, operations and recovery. The design is recorded in
[ADR 0009](adr/0009-place-services-on-nodes-with-a-topology-block.md) and
[ADR 0010](adr/0010-connect-nodes-through-ssh-and-an-mtls-link.md).

## What you plan

**Nodes.** One node is the **controller**: the machine you run `papaia-ctl` on. It keeps the
configuration directory, the CA keys and the SSH keys, and runs papaia-manager and the RAG
system. Every other node is reached over SSH and holds only what its own services need.

**Placement.** Every core service runs on exactly one node. The services that can be placed:

| Service | Runs | Must run |
|---|---|---|
| `nginx` | Nginx Proxy Manager, its auth sidecar, oauth2-proxy | anywhere; also on several nodes, see [Several proxies](#several-proxies) |
| `keycloak` | Keycloak and its database | anywhere |
| `litellm` | LiteLLM, its database, Prometheus | anywhere |
| `agentgateway` | [the other model gateway](#the-model-gateway): agentgateway, its database, `model-guard`, Prometheus | takes the node of `litellm` unless placed itself |
| `librechat` | LibreChat, MongoDB, Meilisearch, the vector database, the RAG API | anywhere |
| `websearch` | SearXNG, Firecrawl, MCP-Firecrawl, the Jina reranker | with `librechat` while the chat is on, otherwise anywhere |
| `web-search-mcp` | `mcp-websearch`, the [web search](web-search.md) server of the workplace | on the controller |
| `localai` | LocalAI and its model download | on a node with the GPU its image needs |
| `voice` | the speech engines (STT, TTS, model init) | anywhere; a GPU TTS image on a node with that GPU |
| `rag` | Qdrant, its MCP server, the ingester, Tika | on the controller |
| `idp-bridge` | the bridge to an external Keycloak ([ADR 0054](adr/0054-answer-to-the-keycloak-address-with-an-external-keycloak.md)); only there with one | anywhere; the controller unless placed |
| `smtp` | the mail relay | anywhere (best with `keycloak`) |
| `manager` | papaia-manager | on the controller |

Two presets cover the common split into an edge node and an internal node:

- `dmz-split` — Nginx Proxy Manager, Keycloak, the mail relay and the model gateway at the edge.
- `dmz-edge` — Nginx Proxy Manager and the model gateway at the edge; Keycloak stays internal.

**The networks of `rag`.** The override with the networks of the profile
([rag.md](rag.md#networks)) is part of every node's bundle. It connects the services that
run on the same node, among them the workplace and the TLS bridges on the controller.

**Public URLs.** The bundled proxy serves every public URL by host name from its node, so each
URL is a host name without a port (`https://chat.example.org`, `https://auth.example.org`).
With [several proxies](#several-proxies), each URL is served by exactly one of them.

papaia-manager, Qdrant and LocalAI are **published only on request**. Without a public URL of
their own (`--manager-host`, `--qdrant-host`, `--localai-host`), the proxy has no route to them,
and they stay reachable from the internal network only. See the security notes before you
publish the manager through a proxy at the edge.

**Prerequisites on every node:** Docker with the compose plugin (2.20 or newer), Python 3.12
or newer with PyYAML, an SSH server. The nodes' clocks have to be synchronized: tokens carry
`exp` and `nbf`, and a node minutes off refuses every sign-in.

## The topology file

The topology lives in `deployment.yaml` of the configuration directory. A file with the same
block is the reviewable way to set it up:

```yaml
topology:
  mode: distributed
  controller: internal
  link:
    port: 7443
  nodes:
    internal:
      address: 10.0.2.10
      executor: local
    edge:
      address: 10.0.1.10
      executor: ssh
      ssh: {user: papaia, port: 22}
      root: /srv/papaia-node
      gpu: none
  placement:
    nginx: edge
    keycloak: edge
    smtp: edge
    litellm: edge
```

```sh
tools/papaia-ctl topology validate     # names every problem before anything changes
tools/papaia-ctl topology show
```

## Several proxies

With one proxy at the edge, every internal URL takes a detour through the edge node and back
over the link. An add-on that attaches to the proxy alone goes to the edge unless `--node` says
otherwise, and Paperless, which attaches to the proxy and to LibreChat, cannot be placed at all
with `dmz-split` ([Add-ons](#add-ons)).

A second proxy on the internal node changes that. `nginx` is the one service that may name a
list of nodes; the first is the **default proxy**:

```yaml
topology:
  mode: distributed
  controller: internal
  nodes:
    internal:
      address: 10.0.2.10
      executor: local
      npm_admin_host: https://npm-internal.example.org
    edge:
      address: 10.0.1.10
      executor: ssh
  placement:
    nginx: [edge, internal]
    keycloak: edge
    smtp: edge
    litellm: edge
  ingress:                          # optional: host name -> proxy node
    llm.example.org: internal
```

**Which proxy serves which URL.** Every public host name is served by exactly one proxy:

| Host name | Served by |
|---|---|
| a core URL (`--auth-host`, `--librechat-host`, ...) | the proxy on the node of its service; without a proxy there, the default proxy |
| an add-on's web UI | the proxy on the add-on's node, the one it attaches to; without one there, the default proxy |
| the Paperless route | the proxy on the node of the Paperless add-on |
| the main address (entry page) | the proxy of Mein Bereich |
| `NPM_ADMIN_HOST` | the default proxy's admin UI |
| `nodes.<name>.npm_admin_host` | the admin UI of the proxy on that node |
| a name listed under `ingress` | the proxy on the node it names (core URLs, the main address, and an add-on on a node without a proxy) |

`topology validate` and `topology show` list every host name with the proxy that serves it.
Point each name's DNS record at the node of its proxy. TLS for a name ends there: the node
holds that name's certificate and no other proxy does.

**Admin UIs.** The default proxy keeps `NPM_ADMIN_HOST`. Every further proxy needs an admin
URL of its own, `nodes.<name>.npm_admin_host` (`--node=internal=10.0.2.10,npm_admin_host=URL`
on the command line); the realm gets a login callback for each.

**Setup.** On the command line, `--place=nginx=edge,internal` lists the proxies. Interactively,
choice 4 ("as 1, plus a second Nginx Proxy Manager here") is `dmz-split` with a second proxy on
the controller, and "Choose per service" accepts `edge,internal` for `nginx`. Each further
proxy is asked for its admin URL. With choice 4 the URLs of the services on the controller
move to its proxy: the chat, Mein Bereich, the workplace, the manager and the main address are
then served there, while sign-in and LiteLLM stay at the edge. A name that users reach from the
internet has to be listed under `ingress` with the edge's node.

**What follows.** `start` runs `npm-provision` on every proxy node; each proxy creates,
corrects and keeps only its own hosts and removes a core host another proxy now serves. Each
proxy node publishes 80 and 443 on its own address (`INGRESS_HOST_IP`, see the firewall
below). `status`, `doctor`, `backup` and `restore` cover the proxy data and certificates of
every proxy node, since each runs the `nginx` service. An add-on can be installed on any proxy
node and attaches to the proxy there.

With a single proxy, a plain `nginx: edge` or a list of one node, nothing of this is written
and every output stays as it was.

## The model gateway

A distributed installation runs **one** model gateway: LiteLLM, or
[agentgateway](model-gateway.md#agentgateway). On a distributed installation the two do not run
side by side, as they can on one host for a trial: `setup` and `topology validate` refuse it.
A first `setup` chooses agentgateway, as on one host; `--model-gateway=litellm` sets the
installation up with LiteLLM. An installation from before keeps LiteLLM until it is switched.
After a switch, either way, `start` removes the containers of the gateway that is switched off
from every node before it starts a service, and stops where it cannot: both answer as
`litellm`.

**Placement.** agentgateway takes the node of `litellm`, so the presets and a topology written
for LiteLLM hold for both; `placement.agentgateway` (`--place=agentgateway=NODE`) names another
one. Its database, the database's upkeep, `model-guard`, its Prometheus and, with the profile
`memory`, the memory processor run on the same node.

**How the others reach it.** Every service keeps calling `http://litellm:4000`; the link carries
it to agentgateway. papaia-manager reaches the read routes of the gateway (port 15001), a proxy
on another node its administration UI and public `/v1` (15002), and the gateway reaches
Keycloak, LocalAI, the speech engines and Mein Bereich's memory service wherever they run.
`papaia-ctl topology firewall` lists the rows.

**What the gateway's node holds** besides its own env files and configuration: the passwords of
the gateway's database, the hashes of the module keys that `model-guard` checks, the keys of the
model servers its configuration names, and the client secret and session key of its
administration UI. No module key in clear text, and not the key of the gateway's audit source.
With the profile `memory` there is one exception: the node holds in clear the keys with which the
memory processor calls the gateway a second time on behalf of a module
(`infra/memory/gateway/again-*-key`), since the processor sends them as they are.

**Keys and sign-in.** `start` makes the module keys on the controller and hands the gateway's
node its bundle again when they changed. A command that makes or revokes a key later does the
same, and names the node when it cannot: the gateway there accepts the keys it had until the
next `papaia-ctl start` or `node sync`. A `start --node` of another node hands the node the new
files too and warns the same way where it cannot. The signing keys of the realm, which the
administration UI needs, are written by `start` and `agentgateway-ui-keys` from the public
sign-in address, so `agentgateway.<domain>` and the sign-in address have to resolve on the
controller.

**Switching.** Run `papaia-ctl model-gateway migrate-report` while LiteLLM still runs: it lists
what LiteLLM keeps in its database and agentgateway does not read. Then
`papaia-ctl setup --model-gateway=agentgateway` and `papaia-ctl start`, with no `stop` in
between: the nodes do not know the services of the other gateway before that start. With a
reverse proxy of your own, `setup` also needs `--gateway-forwards-removed`
([the public address](model-gateway.md#the-public-address)). The start
removes the containers of LiteLLM from its node; its database, its volume and its keys stay, and
restore points keep the volume. `setup --model-gateway=litellm` and `start` go back. Each
gateway has its own database, so what one recorded is not in the other. An upgrade from a
release before offers the same switch.

**What a distributed installation does not have with either gateway:**

- `person export`, `person erase` and the platform halt run on a single host only.
- The audit rows of a gateway on another node than the controller reach no `papaia-audit`: they
  wait on that node ([model-gateway.md](model-gateway.md#refusal-above-the-route-class)).
- A [declared inference host](model-gateway.md#an-inference-host-of-your-own) works only while
  the gateway runs on the controller, and the hosted test model is not available.
- `papaia-replay` can delete in the gateway only where Keycloak and the gateway both run on the
  controller ([replay.md](replay.md#distributed-installations)).
- A memory service (Mein Bereich) on a node where nothing else calls the gateway has no route to
  a model. In the presets it shares its node with other callers of models.

## Setting it up

A distributed installation is set up as a **new** installation. An existing single-host
installation keeps its shape (`setup --topology=distributed` refuses it and changes nothing).
To move one onto several machines, set the distributed installation up in a new configuration
directory and bring the data over with `backup` and `restore --only=...`.

```sh
tools/papaia-ctl setup --config-dir=/srv/papaia-config \
  --app-host=https://papaia.example.org --auth-host=https://auth.example.org \
  --librechat-host=https://chat.example.org --litellm-host=https://llm.example.org \
  --topology-file=topology.yaml
```

Interactively, `setup` asks "on this machine or on several machines" and then for the
machines, the preset or a node per service, and the link port. It then prints the topology and
the firewall rules, and writes a join archive for every node that is not enrolled yet.

### Enrolling a node

On the controller `node add` (or `setup`) writes a **join archive**: the checkout, an install
script, the node's `authorized_keys` line and the fingerprint of the controller's key. On the
node, as root:

```sh
tar -xzf papaia-join-edge.tar.gz
sudo ./papaia-join-edge/install.sh
```

The script creates the unprivileged user `papaia` (in the Docker group), the node directory
(`/srv/papaia-node`) with the first checkout, and an `authorized_keys` entry that allows the
controller's key exactly one command, from the controller's address only. It prints the node's
SSH host key fingerprints. Back on the controller:

```sh
tools/papaia-ctl node check edge   # shows the host key fingerprint; confirm it against the script's
tools/papaia-ctl start
```

With an admin login on the node, `node add edge --address=10.0.1.10 --bootstrap=admin
--admin=you@10.0.1.10` does the same in one step. Your login and `sudo` are used once and
nothing of them is stored.

## The firewall

```sh
tools/papaia-ctl topology firewall [--format=table|json|csv]
```

This lists every connection between the nodes. For `dmz-split`:

| From | To | Port | What |
|---|---|---|---|
| internal | edge | 22/tcp | control channel (SSH, forced command) |
| internal | edge | 7443/tcp | link: keycloak, litellm, the public auth host |
| edge | internal | 7443/tcp | link: librechat, and whatever is published (localai, papaia-manager, qdrant) |

While a model route goes to a [declared inference
host](model-gateway.md#an-inference-host-of-your-own), the list also holds one row per host and
port, from the controller to the model server (row K-20 of the
[communication matrix](network.md), through `papaia-egress`). Where the exit reaches such a host
through the corporate proxy (`PAPAIA_EGRESS_UPSTREAM_PROXY`), the list holds the row from the
controller to the proxy (K-18), and the row of the model server names the corporate proxy as its
source. Such a route needs the model gateway on the controller node, so neither preset allows
it. A command that writes the node bundles without rendering (`node add`, `addon start`) stops
while the rendered route is still there and the topology places the gateway on another node.

With the profile `me` on as well, the internal node's link to the edge also carries
`smtp-relay:587`: the test message by mail of Mein Bereich, which runs on the controller.

With the profile `lifecycle` on, every proxy asks the start gate (`papaia-startgate-check`,
which runs with Keycloak) for every request. A proxy on another node than Keycloak, as with
`dmz-edge`, reaches it through the link as `papaia-startgate-check:8081`: the link port of the
check, since `localai:8080` may take 8080 there already. The firewall row of that node lists it.

With a second proxy on the internal node (`nginx: [edge, internal]`), the edge's link no longer
carries the chat, the manager, Qdrant or LocalAI's public URL: the internal proxy serves them.
What is left from the edge to the internal node is what the edge's own services call (LiteLLM
reaching LocalAI); without such a call the row disappears. The internal node's link to the edge
keeps `keycloak`, which its proxy's login sidecar needs as well.

Plus 80 and 443 (`INGRESS_HTTP_EXT_PORT`/`INGRESS_HTTPS_EXT_PORT`) from the users to the
node of each proxy. That node's bundle binds the edge ports through `INGRESS_HOST_IP` to the
node's `ingress_ip` when set, otherwise to the node's address (every address when the node
is known by name), while its `HOST_IP` keeps the other published ports on loopback. Set
`ingress_ip` when users reach the node on another interface than the other nodes do; a node
with an explicit `bind_ip` and no `ingress_ip` uses `bind_ip` for both.
papaia never changes a firewall; open exactly these. `doctor` names a missing rule when a
link cannot be reached.

The link port is published by Docker, so its packets are DNATed before routing and traverse
the host's *forward* chain, never its input chain. Enforce the rules above where forwarded
traffic is filtered (an nftables forward chain, or iptables' `DOCKER-USER`); an input-only
rule set -- plain `ufw` among them -- does not apply to the link port at all.

## Daily operations

| Command | In a distributed installation |
|---|---|
| `start [--node=NAME] [--addons]` | Renders, hands each node its release and bundle, then starts in order: link gateways, Keycloak and the mail relay, the model gateway, the application, the proxy last. A failing node stops the sequence and is named. Without `--profiles`, each node first removes the containers of services that no longer run there (a profile switched off, or a service placed on another node); their volumes stay. |
| `stop [--node=NAME] [--clean-up] [--addons]` | The same order backwards. |
| `status [--json]` | One report, a section per node; JSON adds `node` and `nodes`. |
| `doctor [--json]` | The controller's checks plus `nodes` (each node's own checks, named in the summary when they warn or fail, version skew, clock), `links` (a TLS handshake per link, certificate expiry) and `file_modes` (the config dir keeps the mode 600 of the link keys; not the case on a Windows drive in WSL2 without `metadata`). |
| `audit deliver` | Takes over the audit rows that wait in the outbox of the other nodes, delivers the controller's outbox and has each node remove the rows papaia-audit acknowledged ([`audit.md`](audit.md#rows-of-other-nodes)); `start` does the same once the nodes run. |
| `node list --check` | Every node, its address, its services, whether it answers. |
| `node renew-link NAME` | A new link certificate for the node; `doctor` warns 30 days before one expires. |
| `node remove NAME` | Stops the node's link gateway and deletes its SSH key and link certificate. Follow it with `node sync --all` (see the security notes). |
| `node sync NAME\|--all` | Hands the nodes their current bundles. A gateway whose link files changed is restarted, which cuts the streams open through it; so does `start`. |

Each node writes one line per command it receives, refused ones included, to
`<root>/audit.log`.

**Which release a node gets.** In a Git checkout, the nodes get the release tag of the
controller's `VERSION` (`v1.9.0`), and only when the checkout is at that tag with no tracked
file changed. Otherwise `start`, `node sync` and the join archive refuse, since a node would
record a version its files do not match. A release tarball ships as it is. For development on a
branch, `PAPAIA_ALLOW_UNTAGGED_CHECKOUT=1` ships the working tree, uncommitted changes
included.

## Backups

```sh
tools/papaia-ctl backup [--only=node:edge|module:NAME|volume:NAME|addon:NAME]
tools/papaia-ctl restore [--restore-point=ID] [--only=...]
```

A restore point holds the whole installation and is stored on the controller, in the same
catalogue as on one host:

- the controller's configuration directory (every node's bundle, the CA and SSH keys),
- every named volume of every node, streamed from the node (its writers paused meanwhile),
- the state a remote node keeps itself (the proxy's database and certificates),
- the data of add-ons placed on a node.

Nothing stays at the edge, and secrets do not pile up there.

**A restore point is not one moment across nodes.** The nodes are archived one after another,
so Keycloak's database and LibreChat's can be a few minutes apart. That is the same as restoring
one of them on its own: an account created in between exists in Keycloak but not yet in
LibreChat, and LibreChat creates it again at the next sign-in. The audit database is archived
last, after the data of every node ([audit.md](audit.md#backup-and-restore)).

`restore --only=node:edge` puts back the data of the edge node only: it stops the services
there whose data it replaces, writes the data back and starts them, and touches no other node.
A whole restore stops every node, puts the configuration back, hands every node its bundle and
release again, writes back each node's data and starts the installation. Where that start does
not complete, the data is back all the same: `restore` says so and ends with exit code 3. Fix
the cause it names, then run `papaia-ctl start`. Restore points of a single host are refused in
a distributed installation, and the other way round.

**The core start gate** (profile `lifecycle`). Its state and its erasure journal lie on the
node of Keycloak. A restore that replaces Keycloak's database sets the gate back before the
platform opens ([lifecycle](./lifecycle.md#core-start-gate)); the node's checkout has to be of
this release, and state and journal are asked for before anything is touched. The restore
points of a distributed installation do not record what the journal held, so the time decides:
every deleted account and removed group, and every change since the day before the point was
taken, is applied again. Where the set-back of an earlier restore is still pending, the earlier
of the two times counts. Accounts whose password or directly assigned role changed since then
are deactivated, which `restore` says before the confirmation; how to activate them again is in
[Wiederherstellung](./de/wiederherstellung.md#konten-nach-dem-rückweg-freigeben). As after a
restored snapshot, the gate also resets the chat sessions and applies the erasures and key
revocations of the chat and model gateway journals again. Where `papaia-replay` cannot run
these jobs, the platform stays closed until two administrators open it without them
([replay](./replay.md#distributed-installations)).
Chat or model gateway data is not restored without that database while a journal of the
controller records a later erasure. A restore of the gateway data deletes the model keys
revoked since the point again once the gateway runs (with `--no-restart`, at the next
`start`). A distributed restore does not open encrypted restore points yet.

## Upgrades

```sh
tools/papaia-ctl upgrade [--version=X.Y.Z] [--dry-run]
```

All nodes move to the same release in one run ("stop the world"):

1. Every node has to answer, or nothing starts.
2. A restore point of the whole installation is taken (R0; mandatory) and the write lock of
   the staged upgrade is switched on (see the README, `upgrade`).
3. The installation is **locked**, then stopped on every node, and the controller's checkout
   moves to the release.
4. Every node gets the release. Each migration runs where its data lives: a migration that
   reshapes a service's data runs on that service's node, the others on the controller. The
   ledger records which node ran each one.
5. The configuration is rendered again and the installation starts in order. The lock is
   released.

While the lock is set — and whenever a node runs another release than the controller —
`start`, `backup`, `setup` and the add-on commands that start or stop containers refuse with the
reason. What still works: `upgrade` itself, the way back (`restore`), `stop`, `status`, `doctor`
and the `node` commands.

The lock is taken once every node is stopped and released as soon as the releases agree
again: when the upgrade finishes, when its last step (the start) fails, or when moving the
checkout fails. A retried `upgrade` is not held up by it.

If the upgrade fails, it prints the way back for the controller and for each node:
`stop --clean-up --addons`, `git checkout` of the previous tag and
`restore --restore-point=ID`. The stop comes first because the previous release does not know
every service and add-on of the newer one. The restore puts the
configuration back, and with it every node's previous release; `upgrade --release-lock -y`
then ends the write lock. `start --addons --unlock` still releases the installation lock of an
upgrade that was abandoned without a restore point (an upgrade from a release before the
staged upgrade).

## Add-ons

```sh
tools/papaia-ctl addon install docs --path=../papaia-addons/docs [--node=NAME]
tools/papaia-ctl addon start docs && tools/papaia-ctl start
```

An add-on runs on any node, also when core services it attaches to run on others. Its Docker
network exists on its own node; the link gateway carries it to those services and back, for the
connections the manifest declares ([ADR 0062](adr/0062-carry-the-networks-of-an-add-on-over-the-link.md)).
`start` after `addon start` joins the core services of the other nodes.

Without `--node`, the add-on goes to the node of the services it attaches to when they share one,
else to the controller. With [several proxies](#several-proxies), the proxy counts as being on
every proxy node: one that attaches to the proxy alone goes to the controller when the
controller runs a proxy.

**What crosses.** On the add-on's node a small gateway container (a *lane*) answers on the add-on's
network as `keycloak:8443`, `papaia-audit:8443`, `model-gateway:4000` and so on, for the services
of the manifest that run elsewhere and for nothing else. On the node of such a service the
network exists under the same name, and a lane answers there as the add-on's containers, on the
ports of `integration.nginx`, `exposes[].address`, `events.receive.address` and the chat fragment.
Each has its row in `topology firewall`, on the link port both nodes already use. The lanes are
Compose projects of their own, `<project>-link-<add-on>`; `start`, `stop` and `addon` handle them.

**On another node than the controller** an add-on finds the files it mounts from the configuration
directory in its node's bundle: its certificates (`pki:`), its audit certificate, the catalog, the
allow lists, the keys of its service accounts. `start` hands them over again after the realm
sync. Its volumes, its keys and its erasure journal (in the backup directory of the node) stay on
its node; the volumes are part of every restore point.

**Another node later.** `addon uninstall`, then `addon install --node=OTHER`. Its volumes stay on the
node it leaves, so it starts empty there; a module that numbers its audit rows starts over as well, and
papaia-audit takes them after `papaia-ctl audit continue` ([audit.md](audit.md)).

**Where the modules of the suite run:**

| Installation | Flow, Studio, Data | Assist |
|---|---|---|
| every core service on the controller | any node | any node; the controller with the profile `lifecycle` |
| `dmz-edge` | any node | any node; the controller with the profile `lifecycle` |
| `dmz-split`, external Keycloak | any node | any node; refused with the profile `lifecycle` unless papaia-lifecycle runs on its node |
| `dmz-split`, bundled Keycloak | refused | refused |

**What stays refused**, with the reason and before anything is installed; `--force` does not
change it:

- a module with clients, accounts or roles of its own while the **bundled Keycloak runs on another
  node than the controller** (`dmz-split`): the realm sync needs the add-ons, pairings and names
  register of the controller. Use `dmz-edge`, or an external Keycloak;
- an add-on that declares `revocations:`, away from papaia-lifecycle: the list is a volume;
- Paperless away from its proxy or its other services: it takes the person from a request header;
- an add-on that mounts something else of the configuration directory than named above, on
  another node than the controller;
- a core service the link has no port for, and a web interface not in the list form of
  `integration.nginx`.

An add-on on a remote node travels in that node's bundle, and `start --addons`, `addon start` and
`addon stop` run it there. `ADDON_API` and the manifest contract are unchanged. The workplace
presets of an add-on reach the workplace from any node: the controller renders them
([architecture, "Workplace presets"](architecture.md#workplace-presets-platformpresetsjson)).

A pairing can bring a core server onto an add-on's network as well: the TLS bridges
`qdrant-mcp-tls` and `qdrant-ingest-tls` of the profile `rag` for `flow-engine -> mcp-qdrant`
and `flow-engine -> mcp-qdrant-ingest`, the manager's TLS bridge `manager-tls` for a
pairing with `papaia-manager-api`. The link carries them like the services an add-on attaches.

With an external Keycloak, an add-on that attaches `keycloak` reaches `idp-bridge`, which runs
once in the installation, on its own node or over the link. The clients of the add-ons of
every node are created from the controller
([external-realm.md](external-realm.md#a-distributed-installation)).

What an add-on brings for LibreChat travels in the bundle of the node that runs
LibreChat, which need not be the add-on's node. `start` installs them there.

## Security notes

- **The edge is the trust anchor of whatever runs there.** With Keycloak at the edge, a
  compromised edge node can issue tokens for every service. Choose `dmz-edge` when identity has
  to stay internal.
- **A second proxy keeps internal names inside.** With `nginx: [edge, internal]`, the names
  the internal proxy serves, their certificates and the add-ons behind them never reach the
  edge node. Each name is served from one node only, so a name you want reachable from the
  internet has to be served by the edge's proxy (move it with `ingress` if needed).
- **The manager stays internal unless you publish it.** It holds the Docker socket of the
  controller. Publishing it through a proxy at the edge opens a route from the edge to it, and
  with `dmz-split` the same edge node can issue tokens. A compromised edge node could then act
  as an administrator of the manager. Keep the manager on the internal network, or choose
  `dmz-edge` if you publish it.
- **The LLM gateway sees everything sent to a model.** With the gateway at the edge, prompts and
  the document text that RAG and the add-ons hand to a model pass through the edge node.
- **The control channel.** The `papaia` user is in the Docker group, which is root-equivalent.
  Its key can run only `papaia-ctl node-shell`, only from the controller's address. The shim
  accepts a short list of verbs, checks every name against the node's bundle, and logs every
  call. It is not a sandbox against the key's holder, though: installing a release or a
  bundle, which is what the channel is for, can replace the shim itself. **Whoever holds the
  controller's configuration directory controls every node.** Protect it like the CA keys it
  contains, and keep the backups that contain it just as tight.
- **Between the nodes** every service connection is mutual TLS with a CA of its own, separate
  from Keycloak's. Its key never leaves the controller, and each node only reaches the services
  the edge table allows it. A peer that is down means a refused connection, never clear text.
- **No revocation.** The link CA keeps no revocation list. A replaced or removed node's
  certificate stays valid until it expires (up to 397 days). What shuts a removed node out
  is the per-client ACL: the other nodes drop it when their gateways restart with the new
  bundles, so run `papaia-ctl node sync --all` right after `node remove`. The ACL is matched
  on the node's name, so it does not help against a node that is compromised while it is
  still part of the installation. For such a node, `node remove` it first, since every node
  in the topology gets a leaf of the new CA, then rebuild the link CA: delete `link-ca/` in the
  controller's configuration directory and run `node sync --all`. Every gateway restarts,
  which interrupts the streams through it.
- **What a node holds:** its own services' env files, configuration and certificates, its link
  certificate and key. No secret of a service on another node, no CA key, no SSH key. The
  node of Keycloak also holds the secrets of the clients that sign in there, in
  `infra/keycloak/.env` of its bundle, as Keycloak's own database does: with Keycloak at the
  edge those of Mein Bereich and the workplace too, which the role sync sets in the realm.
  The node of an add-on that runs apart from core services holds the private keys of that
  add-on: its platform certificates, its audit certificate, its service accounts and, where the
  add-on mounts it, the installation's erasure key.
- **The routes of an add-on** open on the node level: the node of the service admits the add-on's
  node for that service and port, and the add-on's node admits the caller's node for the declared
  port. A compromised node can use the routes of every add-on it runs and of every service it
  holds, and no other. On its own network an add-on reaches the services it declares; the lanes
  do not listen for anything else, and a lane is on one network of one add-on only.
- **The audit rows of a node** (the realm sync, the proxy hosts) reach papaia-audit through
  the controller, which reads them over the control channel and takes them over as rows of the
  source `papaia-ctl` (two more verbs of the shim, `audit-outbox-read` and `audit-outbox-drop`;
  [`audit.md`](audit.md#rows-of-other-nodes)). Only rows of `papaia-ctl` are taken, but a
  compromised node can write false ones; the row after each batch names the node.

## Recovering the controller

Everything the installation needs, except the node data, is in the controller's configuration
directory, and every restore point holds that directory. To rebuild a lost controller:

1. Prepare a new machine with the controller's address (the nodes accept the controller's key
   from that address only), Docker, and a papAIa checkout of the installed release next to
   where the configuration directory goes.
2. Unpack the configuration directory of the latest restore point:
   `tar -xzf <backup dir>/<id>/papaia-config.tar.gz -C /srv/papaia-config`. It holds the SSH
   keys, the pinned host keys and the link CA, so the nodes accept the new controller as before.
3. `papaia-ctl doctor --config-dir=/srv/papaia-config` checks the nodes and the links, and
   `papaia-ctl start` brings the installation up again.
4. The controller's own data (its volumes) comes back with
   `papaia-ctl restore --restore-point=<id> --only=node:<controller>`.

Keep the backup directory off the controller (a mount from elsewhere), or it is lost with it.

## Limits

- No high availability: every service runs once, on one node. A node that is down takes its
  services with it.
- No live migration: setup does not move an existing installation onto several machines, and
  placement does not change for a running installation. Moving a service means a new
  installation and a restore.
- Two core services on other nodes that use the same port cannot both be reached by the core
  services of one node, since the gateway has one address there. Validation refuses such a
  placement. It does not hold for add-ons.
- A single proxy at the edge has no route to Mein Bereich or the workplace on the controller. Their
  URLs need a proxy there ([Several proxies](#several-proxies)).
- An add-on's maintenance actions (`addon run`) are not available, on any node. What stays refused
  for add-ons is listed under [Add-ons](#add-ons).
- The services of the profile `rag` reach peers on the controller only. With LiteLLM or
  Keycloak on another node, as in the presets, the search server and the ingester cannot reach
  it.
- Rolling upgrades are not supported. All nodes move together, and the installation is down for
  the duration.
- A model server outside the stack is a route only through a [declared inference
  host](model-gateway.md#an-inference-host-of-your-own) and only while the model gateway runs on
  the controller node; the hosted test model is not available.
- One model gateway only; what neither offers is listed under
  [The model gateway](#the-model-gateway).

## Names

A few names differ from the ones the planning issues used:

| In the issues | In papAIa |
|---|---|
| the services "Nginx Proxy Manager", "LibreChat websearch" | the placement keys `nginx`, `websearch` |
| a node's config directory | the node's `root`; its configuration is `<root>/config` |
| the link gateway's "own profile" | the Compose profile `link-gateway` |
| the verbs `compose-up\|down\|restart\|ps\|pull\|logs` | also `compose-stop`, so `stop` keeps the containers, as on one host, `compose-prune`, which removes what no longer runs on the node before a whole `start`, and `gateway-prune`, which removes a switched-off model gateway before any `start` |

## papaia-manager

papaia-manager runs on the controller and, from version 1.6.0 (bundled with 1.8.0), follows the
nodes. A *Nodes* page lists them with their services, address, status, version and link health,
adds a node with its enrolment commands, confirms the host keys it offers, hands it its bundle
and removes it; each of these changes needs a fresh sign-in at Keycloak on top of the admin role.
Services has a section per node, Host has a node selector, the dashboard widgets and the
notifications look at every node, the Backup page backs up one node or all and restores a remote
node as a whole, and the Upgrade page shows the release of each node. Module, overlay and mail
changes run on the node of the module and then on the nodes of the proxy and of Keycloak; if one
of those two does not answer, the change stays in place and the job names the `papaia-ctl start
--profiles=<profile> --node=<node>` that catches the node up. Switching a module off keeps its
data, because `stop --volumes` is refused across nodes. An add-on's maintenance actions are
refused as well (papaia-manager 1.7.0), since `papaia-ctl addon run` is single-host. While an
upgrade has not finished or a node runs another release, every admin page says so and refuses
what `papaia-ctl` would refuse.
The manager reaches the nodes only through the core's own commands, with the keys the core keeps
in the configuration directory.

## Checking it on real machines

[Validating a two-node installation](distributed-validation.md) is the hand-run check of all of
this on two VMs with a firewall between them.

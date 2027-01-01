# Network routes and the communication matrix

Every connection the installation makes or accepts is a row of one file,
[`security/comm-matrix.yaml`](../security/comm-matrix.yaml): inbound to the edge, between the
Docker networks, made by the Docker host itself, and outbound. `papaia-ctl topology firewall`
prints it with the targets of the installation, `papaia-ctl doctor network` checks the one
direct route against the host, and this page explains it. There is no second, hand-kept list.

## The rows

Each row names `id` (`K-01` …), `direction` (`inbound`, `internal`, `outbound` or `host`),
`from`, `from_network` (the network the connection leaves its source on, without the Compose
project prefix), `to`, `ports`, `protocol` (`tcp`, `udp` or `file`), `purpose`, `when` and
`required`. A row that leaves the stack also names its way, `via`:

- `egress` — through the single exit `papaia-egress` ([egress.md](egress.md)), with the allow
  list of its source and the protected hosts in force;
- `direct` — without the exit. Only three rows may: the backup target (K-12) and the audit
  chain heads (K-15), both file system targets, and the SQL source (K-14).

A row with `pending` names what is still missing before its way holds in this release (for
example, SMTP cannot be tunnelled through the exit, so the mail relay still sends directly).
The file is checked strictly: unknown fields, a missing `via`, a direct route other than the
three above or a malformed port stop every command that reads it.

The operator's model server is row K-20: a model gateway (LiteLLM, and agentgateway while it
runs) reaches a model server that papaia does not run only through the exit, and `setup` says so in its summary:

```
Model source: outside the installation (models.example.org:443).
  Inhalte der Anfragen verlassen Ihr Netz. Prüfen Sie Auftragsverarbeitung und Übermittlung.
```

Every model server papaia does not run counts as outside, also one in the company network. Such
a route is either an inference host the operator declared
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own)) or the hosted test model of
a test stack ([hosted-test-model.md](hosted-test-model.md)); otherwise the summary reads `Model
source: inside the installation`.

## The direct route to the SQL source (K-14)

A SQL source is a protected host whose catalog entry is `mssql.<name>`, in
`$PAPAIA_CONFIG_DIR/security/protected-hosts.yaml` ([egress.md](egress.md#protected-hosts-operators)):

```yaml
- name: erp
  hosts: [erp-sql.example.local, 10.20.0.15/32]
  ports: [1433]
  catalog_entry: mssql.erp
```

Such an entry needs `ports` and at least one IPv4 address or range (from /16): the host rules
work on addresses, not names. `papaia-egress` refuses it for every source, as every protected
host. Then, and only then:

1. **The network.** `mcp-mssql`, the service of the SQL add-on, joins the network
   `<project>-sql-uplink` (`papaia-sql-uplink` for the project `papaia`) next to the networks
   it already has. The network is not internal and has the fixed range
   `PAPAIA_SQL_UPLINK_SUBNET` (default `10.255.254.0/29`, a private IPv4 range from /24 to
   /29 that must not overlap a SQL source). It is IPv4 only (`enable_ipv6: false`, also when
   the Docker daemon turns IPv6 on for new networks by default) and its bridge on the host
   has the fixed name `psql-<id>`, so the host rules can match the interface. `papaia-ctl` writes the override
   `$PAPAIA_CONFIG_DIR/overrides/addons/docker-compose.<add-on>-sql-uplink.override.yml` on
   every `setup`, `start` and add-on operation and removes it with the SQL source or the
   add-on. No other service ever joins the network, and more than one active add-on with a
   service `mcp-mssql` stops the render.

   Every other network of `mcp-mssql` must be internal (`internal: true` in the add-on's
   compose file). Docker gives a container its default route on a network that is not
   internal; on a second such network the SQL traffic would leave with a source outside the
   uplink range, the host rules would drop it, and the route would not work. `doctor network`
   reports that case as `fail`.
2. **The host rules.** `papaia-ctl` writes
   `$PAPAIA_CONFIG_DIR/security/sql-uplink-rules.sh`. Load it as root on the Docker host after
   `setup` and after every change of the SQL sources:

   ```sh
   sudo sh "$PAPAIA_CONFIG_DIR/security/sql-uplink-rules.sh"
   ```

   It replaces the installation's own chain `PAPAIA-SQL-<id>` in one step
   (`iptables-restore --noflush`) and puts the jump to it first in the chain `DOCKER-USER`,
   which Docker evaluates before its own rules
   ([Docker documentation](https://docs.docker.com/engine/network/packet-filtering-firewalls/)):

   | From | To | Rule |
   |---|---|---|
   | the uplink range, entering on the bridge `psql-<id>` | each listed address, each listed port (TCP) | allowed |
   | the uplink range on any other interface (a forged source) | anything | dropped |
   | the bridge `psql-<id>` | anything else | dropped |
   | any other container | a listed address | dropped |
   | any other container | a listed port (TCP) | dropped |

   The last rule has an effect beyond the installation: `DOCKER-USER` sees all traffic the
   host forwards, so it also drops forwarded TCP traffic to a listed port (for example 1433)
   that has nothing to do with papaia, such as another installation's or another container's
   connection to a SQL Server elsewhere, traffic to a port published on the host with that
   number, and traffic between containers on one bridge when `br_netfilter` passes bridged
   traffic through iptables. Run other SQL clients on this host only through a SQL source of
   this installation, or on another host.

   papaia never changes the host firewall itself: the commands that do run as root, papaia-ctl
   does not. On Docker Desktop the chain lives in Docker's VM.

   The rules live in the running kernel only and are gone after a reboot of the host (on
   Docker Desktop: after a restart of its VM). Until they are loaded again nothing narrows the
   uplink: `mcp-mssql` reaches any address and other containers are not kept away from the
   SQL source. `doctor network` reports `fail` (`host rules not loaded`) in that state. Load
   the file again after every boot, for example with a systemd unit that runs after
   `docker.service`:

   ```ini
   # /etc/systemd/system/papaia-sql-uplink-rules.service
   [Unit]
   Description=Host rules of the papaia SQL uplink
   After=docker.service
   Requires=docker.service

   [Service]
   Type=oneshot
   ExecStart=/bin/sh /srv/papaia-config/security/sql-uplink-rules.sh

   [Install]
   WantedBy=multi-user.target
   ```

   Use the absolute path of `$PAPAIA_CONFIG_DIR` and enable it once with
   `sudo systemctl enable --now papaia-sql-uplink-rules.service`. Docker creates `DOCKER-USER`
   when it starts, so the unit must run after it. Saving the rules with `iptables-persistent`
   works too, but the file is then a second copy that must be saved again after every change
   of the SQL sources; the unit always loads the current file.
3. **The check.** `papaia-ctl doctor network` (part of every `doctor` run) compares:

   - the network: created, not internal, the rendered range and bridge name, no IPv6 (neither
     `EnableIPv6` nor an IPv6 range), no member other than `mcp-mssql` of the SQL add-on,
     and no other network of `mcp-mssql` that is not internal;
   - the host rules: `iptables -S` of the chain equals the rendered rules, in order, and the
     jump is the first rule of `DOCKER-USER`.

   A drifted, missing, misplaced or additional rule, another member or another range is
   `fail`, as are IPv6, another bridge and a second network with a route out. Rules that
   cannot be read (not root, no `iptables`, inside a container, Docker
   Desktop) are `warn` and say `not verified`; run `sudo tools/papaia-ctl doctor network` on
   the host. Without a SQL source the check reports `skip`.

To remove the route, delete the SQL source from `protected-hosts.yaml`, run `papaia-ctl
start`, and remove the chain:

```sh
sudo iptables -D DOCKER-USER -j PAPAIA-SQL-<id>
sudo iptables -F PAPAIA-SQL-<id> && sudo iptables -X PAPAIA-SQL-<id>
```

The chain's name is in the rules file and in `doctor network --json` (`details.chain`).

## Address range of the networks

Without a setting, every network of the installation takes a range from Docker's default
address pools. When those overlap the company network, when two installations on one host
have to keep to ranges planned for them, or when they run out, give the installation a pool
of its own ([ADR 0032](adr/0032-place-every-network-in-one-operator-given-address-pool.md)):

```sh
tools/papaia-ctl setup --subnet-pool=10.240.0.0/16
tools/papaia-ctl start
```

- **The pool** (`PAPAIA_SUBNET_POOL` in the root `.env`, sticky) is a private IPv4 range inside
  10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. It is cut into blocks of `/PAPAIA_SUBNET_BLOCK` (24
  to 28, default 24, `--subnet-block=N`) and must hold at least 16 of them: /8 to /20 for blocks
  of /24, up to /24 for blocks of /28. The core networks take 15 of them, `papaia-extract-net` of
  the workplace a sixteenth, and the profile `rag` four more while it is on (`papaia-rag-net`,
  `papaia-rag-extract-net`, the ingester's exit and the network of the TLS bridges with the
  workplace; a fifth while the ingester is linked to the connection registry): a pool of 16
  blocks holds neither `rag` nor an add-on nor an exit. The
  exits and the networks of add-ons need further blocks, and agentgateway, the model gateway of
  a new installation, takes six more than LiteLLM, so choose a pool of at least 32 blocks
  (/19 for blocks of /24, /23 for blocks of /28). When the pool is too small, `setup` and `start`
  refuse and name both settings; `doctor network` warns once no block is left.
- **The core networks** take the first blocks in a fixed order: `papaia-net` the first, then
  `papaia-egress-net`, the three audit networks, `papaia-lifecycle-net`, the three replay
  networks, `papaia-chat-relay-net`, `papaia-docker-gate-net`, `papaia-prefs-db-net`, the two
  networks of the connection registry and `papaia-work-db-net`. A network of a profile
  (`papaia-extract-net` of `work` and `rag`, `papaia-rag-net` and `papaia-rag-extract-net` of
  `rag`, and the six of `agentgateway`: `papaia-model-guard-net`, `papaia-memory-gateway-net`,
  `papaia-memory-processor-net`, `papaia-model-metrics-net`, `papaia-model-db-net`,
  `papaia-replay-usage-net`) takes the next free block only while its profile is on. Their
  addresses depend on the pool alone and do not change from start to start.
- **Every other network** gets the next free block once and keeps it
  (`$PAPAIA_CONFIG_DIR/subnet-pool.json`): the exits of LiteLLM, agentgateway,
  papaia-audit and papaia-lifecycle while they are on, and every network an active add-on's compose file
  creates without a range of its own (its app, egress, isolated and offered networks, its
  `default` network). The block of a core exit is given back when it is switched off,
  the blocks of an add-on when it leaves `deployment.yaml`. Docker keeps the network of an
  exit that was switched off and refuses a second network with its range, so another
  network gets the block only after that one is gone (`docker network rm <network>`, or the
  next `stop --clean-up`). An assigned block changes only for a network that does not exist
  yet while another one holds its block. `doctor network` names such a leftover network;
  when only blocks of such networks are left, `setup` and `start` name what to remove.
- **A network with a range of its own** keeps it: an add-on network that declares `ipam`
  in its compose file (the variables of the root `.env` and of the add-on's `.env`
  resolved), and the SQL uplink with `PAPAIA_SQL_UPLINK_SUBNET`. Such a network is not
  placed and never counts as outside the pool. Its range must not overlap an assigned
  block: `setup` and every render refuse it and name the network (Docker would refuse to
  create one of the two); choose a pool that leaves it out, or move the add-on's range.
- **The overrides** are `$PAPAIA_CONFIG_DIR/overrides/docker-compose.subnet-pool.override.yml`
  for the core and `overrides/addons/docker-compose.<add-on>-subnets.override.yml` per
  add-on, written on every `setup`, `start` and add-on operation. Without the variable
  they are removed and Docker's default pools apply as before.
- **Checks.** `setup` refuses, before it writes anything, a range that is not private
  IPv4, a prefix outside the limits, a pool too small for the networks of the installation
  and a pool that overlaps a Docker network of another stack (it names that network).
  `start` checks the host again before the first container and also refuses while a
  network of the installation without a range of its own lies outside the pool.
  `doctor network` reports both as
  `fail` with the fix. papaia-ctl never removes or changes a network that is not its own.
  `restore` removes the networks of an add-on the restore point does not hold, since the
  start would count them as another stack's; one still in use stays and is named.
- **Addresses that follow the pool.** The mail relay accepts mail from the pool only
  (instead of every private range) unless `SMTP_RELAY_ALLOWED_CLIENTS` is set in
  `infra/smtp-relay/.env` or the root `.env`; an operator's list is kept as it is. An
  add-on network with a range of its own lies outside the pool by design: when it attaches
  `smtp-relay`, add its range to `SMTP_RELAY_ALLOWED_CLIENTS` together with the pool
  (for example `127.0.0.0/8,10.240.0.0/16,10.231.21.0/24`), or its services cannot send
  mail; `NO_PROXY`
  of LiteLLM (hosted model) and papaia-lifecycle (federation) lists the assigned range of
  `papaia-net` and `papaia-lifecycle-net`, never an exit network; an internal egress target
  (`security/egress-internal-targets.yaml`) that overlaps the pool is refused.

**Changing the pool.** Run `setup --subnet-pool=NEW` (it names the networks still in the
old range), then `papaia-ctl stop --clean-up --addons` (containers and networks go, volumes
stay) and `papaia-ctl start`. `setup --no-subnet-pool` returns to Docker's default pools
with the same two steps. A distributed installation is refused the option; its nodes keep
the pools of their own Docker daemons. As an alternative the operator can set
`default-address-pools` in the Docker daemon, which restarts every container on the host.

**A network of an uninstalled add-on.** A core service that joins a network of an add-on (the
edge proxy, a service a pairing reaches, `papaia-egress`) keeps it after the add-on's own `down`
("Resource is still in use"). The network then keeps the range it took from the pool, belongs to
no project of the installation any more, and `start` refuses with "overlaps the Docker network
... which does not belong to this installation". `addon uninstall` therefore detaches the core
containers from every network that carries the add-on's Compose project label and removes it; the
core keeps running. A network that a container of another project still uses is kept and named
with the command that removes it. On a host where an earlier release left such a network behind,
remove it by hand and start again:

```sh
docker network inspect <network> --format '{{range .Containers}}{{.Name}} {{end}}'
docker network disconnect <network> <container>   # for each container listed
docker network rm <network>
tools/papaia-ctl start
```

**When Docker's default pools run out.** Without a pool of its own, every network of an
add-on that declares no range takes one from Docker's default address pools, next to the
networks of every other Compose project on the host. Paperless 3.1.0 (papaia-addons 1.6.0)
declares seven networks, three more than 3.0.0 (`paperless-model-net`,
`paperless-bridge-net`, `paperless-bridge-out`). Once the default pools are used up,
`start`, `addon start` or `addon upgrade` cannot create a network, and Docker answers with one of
these, depending on the Docker Engine release:

```text
all predefined address pools have been fully subnetted
could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network
```

Then give the installation a pool of its own, which also works on a running installation:
`setup --subnet-pool=CIDR`, `stop --clean-up --addons` and `start`, as under "Changing the
pool" above. All networks of the installation, those of the add-ons included, then lie in
the pool. On a host that already runs many networks, do this before `addon upgrade
paperless` to 3.1.0, or widen `default-address-pools` of the Docker daemon.

## `topology firewall`

```sh
tools/papaia-ctl topology firewall [--format=table|json|csv]
```

On one host it prints the rows of the matrix that leave the host: the ones that always apply,
and the configured targets of the mail relay (K-10), the SIEM (K-11, while
`PAPAIA_AUDIT_SIEM_TARGET` is set), the SQL sources (K-14, one line per address), the
directory of the upstream provider (K-17, while federation is on), the corporate proxy (K-18),
a model server outside the stack (K-20) and an external Keycloak behind the bridge `idp-bridge`
(K-38). Rows still pending in this release are left
out. Below the table come the host rules of the SQL source and the command that loads them;
`--format=json` gives `routes`, `host_rules` and `rules_file`. In a distributed installation it
lists the connections between the nodes and those to model servers outside the stack (K-20),
through the corporate proxy (K-18) where one is in front of them
([distributed.md](distributed.md#the-firewall)).

Limits: the uplink is IPv4 only; IPv6 addresses of a SQL source are refused. The host rules
cover containers; the host's own processes are not filtered.

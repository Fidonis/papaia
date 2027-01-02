# The single exit: papaia-egress

Everything that leaves the stack for the outside goes through one service, `papaia-egress`
(profile `egress`). The profile is always on: `papaia-ctl setup` (and with it `upgrade`) adds it
to `COMPOSE_PROFILES` whenever it is missing.

```
service --> egress network of its add-on --> papaia-egress --> [corporate proxy] --> outside
            (internal: true)                  allow list,
                                              protected hosts
```

## What it does

- **Only tunnels.** The proxy accepts HTTP `CONNECT host:port` and nothing else. TLS stays end to
  end between the service and its target; the proxy sees host and port, never content. The one
  exception is the model gateway's plain-http inference host in the LAN
  ([below](#plain-http-to-a-declared-inference-host)).
- **Allow list per source.** A source is one add-on. A connection is allowed only when
  `host:port` is on the allow list of the add-on whose egress network it arrived on, and the
  connecting container sits in the subnet of that network (a container elsewhere that routes to
  the proxy's address on another add-on's network is refused as an unknown source). Host names
  are compared exactly (no wildcards); an IP address only matches the same address. The list is
  the add-on's manifest and the exact hosts the operator set inside the frame of the manifest
  ([Operator hosts](#operator-hosts-operators)).
- **Protected hosts win.** Hosts in `$PAPAIA_CONFIG_DIR/security/protected-hosts.yaml` are
  refused for every source, whatever an allow list says. Names are compared by name and by the
  addresses they resolve to; address ranges cover every address in them. See
  [Protected hosts](#protected-hosts-operators) for how names are resolved.
- **Never reached:** loopback, link-local (including the metadata address 169.254.169.254),
  the unique local addresses of cloud metadata services (`fd00:ec2::254`, `fd20:ce::254`,
  `fd00:c1::a9fe:a9fe`), multicast and unspecified addresses; the proxy's own addresses; its gateways; and every
  network the proxy is attached to apart from its exit network, that is the egress networks of
  all add-ons. An add-on can therefore not reach another add-on's services, the proxy's
  gateways, or the proxy under another add-on's alias. The Docker host's other addresses (its
  LAN and public addresses, its addresses on other Docker networks such as the gateway of
  `papaia-net`) are not known to the proxy and are not blocked by this rule: list them in
  `security/protected-hosts.yaml` (see [Protected hosts](#protected-hosts-operators)).
- **Internal addresses only when the operator opens them.** An address that is not global
  (RFC 1918, carrier-grade NAT `100.64.0.0/10`, `198.18.0.0/15`, unique local `fc00::/7`,
  site-local `fec0::/10`, documentation ranges, ...) is refused, even when an allowed name resolves to it (DNS
  rebinding, a Docker service name). The operator can open ranges for single add-ons (see
  [Internal targets](#internal-targets-operators)); an add-on manifest cannot. IPv4 addresses
  embedded in IPv6 (IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64
  `64:ff9b::/96`, 6to4 `2002::/16`) are judged, and compared with the protected hosts, like the
  IPv4 address itself.
- **No resolver for strangers.** Names that are not on the allow list of the source are not
  resolved, so the proxy cannot be used to send data out through DNS. The proxy connects to the
  address it checked.
- **Fails closed.** No add-on with an egress network: nothing leaves. A configuration the proxy
  cannot read: nothing leaves until it is fixed. A proxy that cannot read its own addresses
  and networks from the kernel: nothing leaves. A connection from any other network (for
  example a core service on the proxy's own network): refused. A protected name that cannot be
  resolved: its last known addresses stay protected, and no opened internal range is used
  until it resolves again.

`papaia-egress` is not on `papaia-net` and publishes no port. It sits on its own network with a
route to the outside and on the egress network of each add-on that declares one.

## Declaring an egress network (add-on authors)

An add-on that needs the outside creates an `internal: true` network in its own compose file,
puts the services that need the outside on it (and only there for their way out), and declares
it in `papaia-app.yaml`:

```yaml
# docker-compose.yml of the add-on
networks:
  egress:
    name: ${PAPAIA_PROJECT:-papaia}-<name>-egress
    internal: true
```

```yaml
networks:
  egress:
    network: ${PAPAIA_PROJECT:-papaia}-<name>-egress
    allow:
      - host: api.example.org
        ports: [443]
    operator_hosts:            # optional (addon_api 33), see "Operator hosts" below
      - "*.example.org"
```

The render checks the declaration and stops, naming the add-on, when

- the network name (after `${PAPAIA_PROJECT}` is resolved) does not start with
  `<project>-<name>-`, or is a core network (`DOCKER_NETWORK`, `papaia-net`,
  `papaia-egress-net`, also with the project prefix) or one of Docker's networks (`bridge`,
  `host`, `none`);
- it is the add-on's own `networks.app_network` (core services join that one through
  `attach` and would count as the add-on), or a network another add-on in `deployment.yaml`
  declares as its app network, egress network or isolated network
  ([isolated-networks.md](isolated-networks.md));
- the add-on's `docker-compose.yml` does not create it with `internal: true` (a network
  created elsewhere, `external: true`, is refused too): otherwise the add-on's services would
  reach the outside around the proxy;
- an allowed host is a single label (a service name inside the stack), starts with `egress-`
  or `papaia-`, or ends in `.docker.internal` or `.localhost`;
- an entry of `operator_hosts` is not a frame (`*.` and a suffix of at least two labels, in lower
  case, without a trailing dot, an address, a port or a path) or the suffix lies in the
  namespace of the stack or of the Docker host.

The declaration belongs to add-on contract generation 7: a core below it would install the
add-on with the declaration unread, so `addon check` reports such a core as incompatible;
`operator_hosts` belongs to generation 33. An add-on that declares it lists
`requires.addon_api: [33]` and no older generation: with `[7, 33]` or without `requires` the check
lets an older core pass, whose render then stops at the unknown field, for every add-on.

`papaia-ctl` then:

1. renders the allow list into `$PAPAIA_CONFIG_DIR/infra/egress/egress.json` on every `setup`,
   `start` and `addon` operation; the proxy picks the change up within five seconds;
2. writes `$PAPAIA_CONFIG_DIR/overrides/docker-compose.<name>.egress.override.yml`, which joins
   `papaia-egress` to that network under the alias `egress-<name>`.

The services reach the proxy as `egress-<name>:3128` (or `papaia-egress:3128`) and use it as an
HTTPS proxy, for example `HTTPS_PROXY=http://egress-<name>:3128`. A declaration that fails a
check stops the render with a message naming the add-on, and no add-on is attached to the proxy
until it is fixed.

The add-on's network must exist before the core joins it. The network is created by the
add-on's first start; `papaia-ctl addon start <name>` then recreates `papaia-egress` with the
new attachment, so the add-on's egress works right away. If that step fails (it warns and the
add-on keeps running) or the network is still missing, the add-on's egress stays closed until
`papaia-ctl start` runs (or `docker compose up -d papaia-egress` with the core's compose files
and overrides). As with the other add-on networks, `papaia-ctl start` starts the add-ons first
when given `--addons` and skips an override whose network is missing. In a distributed
installation the attachment is picked up by the next `papaia-ctl start` of the controller.

`addon upgrade` and `addon rollback` do the same for the version the add-on runs afterwards,
once its containers are recreated and before the core services, proxy hosts and realm are
connected: `papaia-egress` joins the egress network of a version that declares `egress`, and
leaves the one it was on when the version has none (the render removes the attachment, and the
proxy is recreated without it). This happens only on a single host, with the core and
`papaia-egress` running, and for an add-on that was recreated; with `--no-restart`, for an
add-on that does not run, with the core down or in a distributed installation nothing of the core
is touched, and the next `papaia-ctl start` sets it. A step that fails warns and names
`papaia-ctl start`; the upgrade or rollback stays completed. After a rollback the network the
newer version created stays until it is removed by hand (`docker network rm`).

## Protected hosts (operators)

`$PAPAIA_CONFIG_DIR/security/protected-hosts.yaml` is created empty on the first render. Each
entry names a source system that no service may reach through the exit:

```yaml
- name: erp
  hosts: [erp-sql.example.local, 10.20.0.15/32]
  ports: [1433]
  catalog_entry: mssql.erp
```

| Field | Meaning |
|---|---|
| `name` | Short name, lower case (`a-z`, `0-9`, `-`, `_`, `.`) |
| `hosts` | Host names, IP addresses or address ranges (CIDR). Required, not empty |
| `ports` | Optional. The proxy refuses the hosts on every port; the ports are for routes that bypass the exit |
| `catalog_entry` | Optional. The catalog entry the system belongs to. `mssql.<name>` makes the entry a SQL source: `mcp-mssql` then reaches it directly over `papaia-sql-uplink`, limited by host rules to these addresses and ports ([network.md](network.md)); such an entry needs `ports` and an IPv4 address |

Unknown fields, wildcards and malformed entries stop the render, so a typo never turns into a
missing protection.

Host names are resolved by the proxy in the background, every 30 seconds and right after a new
configuration, every 3 seconds while a name has no answer (each lookup gives up after five
seconds, so a slow resolver never holds up a request). Every address a name was seen with stays protected until the configuration changes.
While a protected name has no answer (not yet resolved, resolver failing), the proxy uses no
opened internal range for any add-on, since the host may sit inside it under an address not
known yet; global targets are not affected. List a protected system by its addresses or ranges
as well as by its name, so its protection never depends on DNS.

Also list the Docker host's own addresses here (its LAN address, its public address, and the
gateways of the core Docker networks such as `papaia-net`): the proxy blocks only its own
gateways by itself, and an opened internal range or an allow-list entry would otherwise reach
the ports the stack publishes on the host.

After editing the file, run `papaia-ctl start` (or any `addon` command) to
render it; the running proxy applies it within five seconds of the render. In a distributed
installation whose model gateway runs on another node, the exit on that node gets the list with
`papaia-ctl start`. Do not rely on an `addon` command there: with LiteLLM it sends that node
nothing, unless it starts an add-on placed on it. What the list has to hold for that node is in
[distributed.md](distributed.md#a-declared-inference-host).

## Internal targets (operators)

`$PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml` is created empty on the first
render. An entry opens address ranges inside the company network for the add-ons it names.
Four services of the stack are sources of their own and are named the same way (the connection
registry, `papaia-connect`, is a fifth and takes no range: [below](#the-connection-registry)): `papaia-audit`
for an internal SIEM target ([audit.md](audit.md)), `lifecycle` for a directory at a
private address in the status sync of the federation
([federation.md](federation.md#the-directory-at-a-private-address)), `litellm` for a declared
inference host whose name resolves to a private address
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own)) and `papaia-rag` for a
document source of the RAG ingester in the company network, such as a Nextcloud in the LAN
([rag.md](rag.md#the-ingesters-way-out)):

```yaml
- name: company-llm
  ranges: [10.20.30.0/24]
  addons: [my-addon]
```

| Field | Meaning |
|---|---|
| `name` | Short name, lower case (`a-z`, `0-9`, `-`, `_`, `.`) |
| `ranges` | IP addresses or address ranges (CIDR). Required, not empty |
| `addons` | The add-ons, or the sources `papaia-audit`, `lifecycle`, `litellm` (which counts for `agentgateway` too) and `papaia-rag`, that may reach them. Required, not empty |

The add-on still needs the host on its allow list, the protected hosts still win, and the
proxy itself, its gateways and the egress networks of the add-ons stay unreachable whatever
range is opened. Unknown fields and malformed entries stop the render.

An opened range must not contain the Docker host's own addresses (for example its LAN address
in `192.168.0.0/16`); otherwise every port the stack publishes there (Keycloak, LiteLLM, the
manager, Qdrant, the reverse proxy's admin port) becomes reachable through the exit. Open the
narrowest range that holds the target, or list the host's addresses in
`security/protected-hosts.yaml`, which wins over every opened range.

## Operator hosts (operators)

Some add-ons reach hosts that depend on the installation and so cannot be in a manifest, for
example `<tenant>.sharepoint.com` and `<tenant>-my.sharepoint.com` of a Microsoft 365 tenant. For
these the operator names exact hosts per add-on, and the add-on has to allow it:

1. The manifest declares a **frame** under `networks.egress.operator_hosts`, for example
   `"*.sharepoint.com"`. A frame is `*.` and a suffix of at least two labels in lower case, not ending in a number; it
   takes in exactly one label below the suffix (`contoso.sharepoint.com`, not `sharepoint.com` and
   not `a.b.sharepoint.com`). An add-on without a frame gets no operator host, whatever the file
   says. A frame alone opens nothing.
2. The operator lists the hosts in `$PAPAIA_CONFIG_DIR/security/egress-operator-hosts.yaml`. The
   render does not create the file; without it nothing changes:

```yaml
- name: contoso
  hosts: [contoso.sharepoint.com, contoso-my.sharepoint.com]
  addons: [my-addon]
```

| Field | Meaning |
|---|---|
| `name` | Short name, lower case (`a-z`, `0-9`, `-`, `_`, `.`) |
| `hosts` | Exact host names in lower case without a trailing dot, at most 256. No wildcard, address, port, scheme or path; the rules of an allowed host apply (at least two labels, not `egress-*`, `papaia-*`, `*.docker.internal`, `*.localhost`). Required, not empty |
| `addons` | The add-ons the hosts are for; each host must lie in a frame of every active add-on named. Required, not empty |

The render adds each host to the allow list of the add-on with port 443 (a host the manifest
lists already gets 443 next to its ports) and stops, naming the file, the entry, the host and the
add-on, when

- an active add-on named in the file declares no frame, or a host lies outside every frame of it;
- an entry is malformed: unknown field, wildcard, address, port, scheme, upper case, trailing dot,
  an empty or too long list, or a name whose last label is a number (`127.1`, `0x7f.0.0.1`), which
  a resolver reads as an address.

A host that is one of the names in `security/protected-hosts.yaml` (compared in normal form) is
not added: the render warns and goes on, so that the protected list reaches the proxy.

Like every unusable declaration, an error in the file or in the frame of one add-on stops the whole
render; the message names the file or the add-on. The configuration and the attachments rendered
before stay in force until it is fixed, so **a host taken out of the file stays reachable as long
as the file or a frame has an error**. `addon install`, `addon upgrade` and `addon rollback` check
the frames of the version they are about to register and refuse one that does not take in a listed
host, before anything changes. The way back that `addon upgrade` takes itself when an image of the
new version may not start is not held by this: it returns to the version the containers still run,
and the configuration is rendered again only by a `papaia-ctl start` after the host is taken out of
the file.

Entries for add-ons that are not installed or not active are checked for form and otherwise
ignored, so an uninstall never stops the exit of the others; a name that is not installed at all
(usually a typo) also gets a warning on the render. After editing the file run `papaia-ctl start`
(or any `addon` command) and check that it succeeds; the proxy applies the change within five
seconds of the render.

The protected hosts still win. The render compares names only, so a protected system listed by
its address stays protected through the proxy, which checks the addresses behind every name
(see [Protected hosts](#protected-hosts-operators)); an internal address behind an operator host is
refused as for any other host unless the operator opened its range for the add-on
([Internal targets](#internal-targets-operators)). The one exception is the one of every
allowed name: with a corporate proxy, a name that does not resolve inside the stack is checked by
name only and goes on to the corporate proxy ([Corporate proxy](#corporate-proxy)). An operator host is no wildcard: the add-on
reaches the names listed and no others in the frame. Reasoning and alternatives:
[ADR 0054](adr/0054-let-the-operator-set-exact-egress-hosts-inside-a-frame-the-add-on-declares.md).

## The connection registry

While the profile `connect` runs on the host, the registry is the source `papaia-connect`
([Connection registry](../README.md#connection-registry-connect)). Its allow list is empty. It
holds exactly one entry, `login.microsoftonline.com:443`, while `CONNECT_M365_PERSONS=direct`
is set in `infra/connect/.env`. That variable is a switch of the installation that only the core
reads (the registry's image does not read it and does not get it): it says that the registry is
set to redeem the tokens of persons at the tenant's
token endpoint itself. The core cannot read the targets stored in the registry's database, so
this setting is what it follows. The operator can add no other host, `RAG_INGEST_EGRESS_ALLOW`
does not apply to it, and a range opened for `papaia-connect` in `egress-internal-targets.yaml`
is not used. The protected hosts win, as for every source.

`papaia-ctl` writes `overrides/docker-compose.connect-net.override.yml`: the registry and the
proxy share the internal network `<project>-papaia-connect-egress` (alias
`egress-papaia-connect`) and nothing else is on it. The proxy is never put on
`papaia-connect-net`, where Mein Bereich, the manager and the add-ons that attach the registry
would share its allow list.

`papaia-connect-net` has a route out only because the registry reads the signing keys of the
identity provider's public address through the host. The override closes that route (the
network becomes `internal`, the registry gets `HTTPS_PROXY` and `NO_PROXY`, Keycloak joins the
network, and the registry's key address is set to `OIDC_JWKS_URL`) only where all of this holds:

- the pinned registry image reads the key address named in ADR 0055 (`src/infra/connect/service-env.json`
  lists it; the image pinned today does not, so the network stays routed);
- the bundled identity provider runs on this host (`AUTH_PROVIDER=internal_keycloak`);
- the installation has a key address (`OIDC_JWKS_URL` in the root `.env` is not empty);
- the master key is held inside the host: `CONNECT_KEY_PROVIDER` is `file`, `pkcs11` or unset, or
  it is `openbao` and the profile `connect-keyservice` runs the key service on this host
  ([connect-keys.md](connect-keys.md), ADR 0062). The key service is on a network of its own
  (`papaia-connect-keys-net`, internal, the registry and the key service only), so nothing leaves
  there, and the registry reaches it by name without the proxy (`NO_PROXY`). An `openbao` the operator
  runs elsewhere, and any other value, leave the route open: the core cannot tell where that server
  is.

The core checks these and nothing more. It cannot know whether the registry's redeemer uses
the proxy: the redeemer reaches Microsoft only if the registry takes an explicit proxy
setting (today it ignores the environment's); otherwise redeeming fails closed once the route
is closed. So the boundary holds only with a registry release that reads the key address and
uses the proxy on purpose; until then the source and its list exist and the network stays
routed. Where a condition does not hold, the network and the registry's settings stay as they
are: a proxy that refused the identity provider would stop every token check.

Known limits, not built:

- An add-on that attaches the registry (`networks.attach: [connect]`) puts it on the add-on's
  own app network, which has a route out; the closed route does not cover that one. It would
  take an internal app network for such add-ons, or an attachment on a network of its own per
  add-on.
- The write-once copy of the journal (`export-journal`, started with an override of the
  registry) loses its route with the others, so a remote target of it is unreachable while the
  route is closed.
- Docker cannot make an existing network internal: Compose recreates it, and with it the
  registry, Mein Bereich, the manager and Keycloak on it, at the next `papaia-ctl start`.
  This is not tested without a stack.

## Corporate proxy

When the outside is only reachable through a proxy of the company network, set in
`$PAPAIA_CONFIG_DIR/.env`:

| Variable | Meaning |
|---|---|
| `PAPAIA_EGRESS_UPSTREAM_PROXY` | `http://host:port` or `http://user@host:port`. The password of the user goes into `$PAPAIA_CONFIG_DIR/infra/egress/upstream-proxy-password` (mode 0600), never into the URL |
| `PAPAIA_EGRESS_NO_PROXY` | Comma-separated host names `papaia-egress` connects to directly; a name covers its subdomains. The allow lists still apply |

Only `papaia-egress` uses the corporate proxy; no other container gets proxy variables. When
the name resolved inside the stack, `papaia-egress` asks the corporate proxy for a tunnel to the
addresses it checked, one after another until one is reached, not to the name, so the corporate
proxy cannot resolve the name to another address. A name that does not resolve inside the stack is checked by name only: the corporate
proxy resolves it, and the address checks of this page (protected ranges, internal addresses)
do not apply to its answer. Keep such names off the allow lists unless the corporate proxy
itself keeps them from internal addresses.

## Audit

Each decision is one JSON line on the proxy's standard output in the shape of `papaia.audit/1`:
`operation` `connect`, `effect` `send`, `result` `allowed` or `denied`, `error_code`
(`not_allowed`, `protected_host`, `blocked_address`, `unknown_source`, `unresolvable`,
`bad_request`, `too_many_connections`, `plain_http_upstream`, `upstream_failed`,
`redirect_refused`), and `detail` with source, host and port (host and port
are empty for a request that could not be read). A refused protected host has the event
`protected_host_denied`. The correlation id is taken from the request header
`X-Papaia-Correlation-Id` when it is valid (at most 64 characters `A-Z a-z 0-9 -`), otherwise a
new one is generated. Content, credentials and tokens are never written.

```sh
docker compose logs papaia-egress | grep '"format": "papaia.audit/1"'
```

A refused tunnel is answered with `403` (`400`/`405`/`411` for a malformed request, `502` when
the target cannot be reached, `503` over the connection limit) and the header `X-Papaia-Error: <error_code>`, so the calling service can show
why.

## Plain http to a declared inference host

A model server in the LAN that the operator declared with `http://` and a private IP address
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own)) cannot be tunnelled to:
an HTTP client sends a plain-http request to its proxy as the request itself
(`POST http://10.20.0.15:8080/v1/embeddings HTTP/1.1`), not as `CONNECT`. The render therefore
lists such a host and port as an `http` target of the source `litellm`, beside its allow list,
and the proxy forwards a plain-http request of that source to exactly these targets:

- the same checks as for a tunnel decide it (source, protected hosts, internal addresses,
  allow list), and the decision is one audit row like any other;
- one request per connection: the request goes on in origin form with `Host` taken from the
  target and `Connection: close`, without `Proxy-*` and hop-by-hop headers, followed by
  exactly the bytes of its `Content-Length`; a request with `Transfer-Encoding` is refused
  with `411`. The response goes back with `Connection: close`, and the connection ends with
  it, so nothing else the source sends reaches the target;
- a redirect (3xx, also behind interim 1xx responses) is not passed on: the source gets `502`
  and one more audit row, `denied` with `redirect_refused`. LiteLLM follows a redirect with
  the whole request body, also to a name it reaches without this proxy, and on plain http
  anyone on the way can write one;
- never through the corporate proxy: with `PAPAIA_EGRESS_UPSTREAM_PROXY` set, the address must
  be listed in `PAPAIA_EGRESS_NO_PROXY`, otherwise the request is refused as
  `plain_http_upstream`.

The proxy sees the content of such a request; it does not log it. Every other source still
gets `405` for anything but `CONNECT`.

## Limits

- Only `CONNECT`, apart from the plain-http targets of the model gateway above. A tunnel
  carries any TCP protocol whose client can open it (the RAG ingester does so for sftp,
  ftp, smb and imap, [rag.md](rag.md#the-ingesters-way-out)). Plain-HTTP proxying for
  add-ons and clients that cannot open a tunnel (for example SMTP from Postfix) do not go
  through this service.
- The allow lists come from the add-on manifests, plus the exact hosts the operator sets inside a
  frame the manifest declares ([Operator hosts](#operator-hosts-operators)). The core sources are the model gateways
  (`litellm`, and `agentgateway` with that profile) while a model route leaves the stack
  ([model-gateway.md](model-gateway.md#an-inference-host-of-your-own),
  [hosted-test-model.md](hosted-test-model.md)), and the RAG ingester (`papaia-rag`), whose list is rendered from its job catalog
  (`papaia-ctl rag egress`, [rag.md](rag.md#the-ingesters-way-out)), and the connection
  registry (`papaia-connect`), whose list is empty or `login.microsoftonline.com:443`
  ([above](#the-connection-registry)).
  Lists maintained at run time by a module, and the other outbound routes of core services
  (identity federation, SIEM export), are not part of this release.
- At most 512 connections at a time, 128 of them from one add-on; a tunnel without traffic in
  either direction for five minutes is closed. One add-on cannot use up the exit of the others.
- In a distributed installation the service runs on the controller, next to the add-ons. A model
  gateway on another node with a declared inference host gets a second one on its node, for
  that gateway alone ([distributed.md](distributed.md#a-declared-inference-host)).

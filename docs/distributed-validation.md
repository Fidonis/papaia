# Validating a two-node installation

The distributed mode rests on assumptions that only real machines can confirm: certificate
trust across the boundary, OIDC discovery through the link, streaming through the gateway,
the firewall rules it needs. This runbook is the hand-run check for them. Run it on two
fresh Linux VMs with a firewall between them. Touch no existing installation and use a
throwaway config directory. Record the result with the report template at the end.

## Setup

| Machine | Role | Runs |
|---|---|---|
| **A** (edge, DMZ) | `edge` | Nginx Proxy Manager, Keycloak (+ Postgres), LiteLLM (+ database), SMTP relay |
| **B** (internal) | `internal`, controller | everything else, papaia-manager among it |

1. On both VMs: Docker with the compose plugin, Python 3.12+ with PyYAML, an SSH server.
   Between them a firewall that drops everything not opened below.
2. On B, in a fresh checkout and with a throwaway config directory:

   ```sh
   # Only until the release is tagged: nodes get a release tag, and this ships the checkout.
   export PAPAIA_ALLOW_UNTAGGED_CHECKOUT=1
   tools/papaia-ctl setup --config-dir=/tmp/papaia-validate --topology=distributed \
       --node=internal=<B address> --node=edge=<A address>,ssh=papaia@<A address> \
       --preset=dmz-split --app-host=https://papaia.<test domain> \
       --auth-host=https://auth.<test domain> --librechat-host=https://chat.<test domain> \
       --litellm-host=https://llm.<test domain> \
       --manager --manager-host=https://manager.<test domain> -y
   tools/papaia-ctl topology firewall --config-dir=/tmp/papaia-validate
   ```

   `--manager` is part of the run because two checks below exercise papaia-manager. The
   preset also places `smtp`, which stays off by default -- setup warning
   "placement of 'smtp' has no effect" is expected unless the mail relay is switched on.

3. Open exactly the rules `topology firewall` prints (plus 80/443 from the clients to A).
   Open them in the chain that sees forwarded traffic (nftables forward chain, iptables
   `DOCKER-USER`): the link port is Docker-published, so it is DNATed before routing and an
   input-only rule set never matches it.
4. Enrol A with the join archive (`node add edge ... --bootstrap=join`, then
   `sudo ./install.sh` on A, then `node check edge`), and start:
   `tools/papaia-ctl start --config-dir=/tmp/papaia-validate`.

## Checks

Mark each one **confirmed**, **refuted** or **blocker**, with a line of evidence (a command
and its output, a log excerpt).

- [ ] **Sign-in across the boundary.** LibreChat on B signs in against Keycloak on A. That
      includes LibreChat's server-side OIDC discovery against the public auth URL. It
      should go through the gateway alias for the auth host (`docker exec` into LibreChat on
      B, `getent hosts auth.<domain>` resolves to the gateway; the discovery document loads
      with the real certificate). If it does not, record the fallback that works: split DNS
      plus a 443 rule from B to A.
- [ ] **Local CA next to a public certificate.** `SSL_CERT_FILE=/certs/local-ca.crt` on
      oauth2-proxy, LocalAI, papaia-manager, qdrant-mcp and the ingester still verifies the
      public certificate of the auth host. If it does not, this is a single-host problem too;
      note it as such.
- [ ] **Chat through LiteLLM on A.** A chat completes from LibreChat on B through LiteLLM on
      A to a provider and back, with SSE streaming. Also run one long answer of several
      minutes; it must not be cut by an idle timeout (the gateway's `timeout tunnel` is 1 h).
- [ ] **Ingress to B.** Nginx Proxy Manager on A proxies `librechat:3080` on B, WebSocket
      included (the LibreChat UI streams; the browser's network tab shows the upgrade).
- [ ] **Keycloak's own certificate.** `https://keycloak:8443` still validates through the
      gateway (SAN `keycloak`). papaia-manager's Users & Roles page (Keycloak) and Models &
      Usage page (LiteLLM) work on B.
- [ ] **Aliases and SNI.** A Docker network alias with a full host name resolves inside the
      containers. Routing by SNI after mTLS termination works with several services behind
      the one link port (`docker logs <project>-link-gateway-1` on A shows the routed
      sessions).
- [ ] **Ports.** The published ports do not collide on the owning node (3080, 8000, 8080,
      6333, 4000, 8443, 8300) or with the link port. `papaia-ctl doctor` passes `ports` on
      both nodes.
- [ ] **Token issuer in the manager.** Confirm that papaia-manager decodes tokens without
      checking the issuer (`jwt.decode` without `issuer=`) and note it.
- [ ] **External OIDC endpoints.** With `AUTH_PROVIDER=external_oidc`, a setup run sets only
      part of the OIDC endpoints for oauth2-proxy and the manager. Note what it actually
      writes.
- [ ] **Realm JSON with secrets.** Check whether `infra/keycloak/realm-import/papaia-realm.json`
      on A can be removed after the first import, or re-rendered without secrets.
- [ ] **One privileged step.** The join archive installs on A with a single `sudo ./install.sh`
      (checkout, user, `authorized_keys` line), and nothing else needs root afterwards.
- [ ] **Firewall rules.** The rules the installation really needs match
      `topology firewall`: SSH and the link port from internal to edge, the link port from edge
      to internal. Close any one of them and observe what breaks (`doctor` should name it
      under `links`).
- [ ] **Clock skew.** Moving A's clock by a few minutes breaks token validation as expected,
      and `doctor` reports the deviation under `nodes`. Move it *backwards*: tokens then
      arrive already expired. A clock running ahead is not necessarily caught -- Keycloak
      sets no `nbf` claim, so only `exp` moves. On VMs, pause the guest agent first
      (it re-syncs the clock within seconds and undoes `date -s`).

## Second pass: two proxies

Run this pass after the checks above, on the same two VMs with a fresh throwaway config
directory. It checks a second Nginx Proxy Manager on B (`nginx: [edge, internal]`) and the
add-ons that need it.

1. Set up with the proxy on both nodes and an admin URL for the one on B:

   ```sh
   export PAPAIA_ALLOW_UNTAGGED_CHECKOUT=1
   tools/papaia-ctl setup --config-dir=/tmp/papaia-validate-2 --topology=distributed \
       --node=internal=<B address>,npm_admin_host=https://npm-internal.<test domain> \
       --node=edge=<A address>,ssh=papaia@<A address> \
       --preset=dmz-split --place=nginx=edge,internal \
       --app-host=https://papaia.<test domain> --npm-admin-host=https://npm.<test domain> \
       --auth-host=https://auth.<test domain> --librechat-host=https://chat.<test domain> \
       --litellm-host=https://llm.<test domain> \
       --manager --manager-host=https://manager.<test domain> -y
   tools/papaia-ctl topology validate --config-dir=/tmp/papaia-validate-2
   tools/papaia-ctl topology firewall --config-dir=/tmp/papaia-validate-2
   ```

2. Point the DNS names at the node `topology validate` names for each (chat, manager and
   `npm-internal` at B; auth, llm and `npm` at A), open the printed rules plus 80/443 from the
   clients to **both** VMs, enrol A and start.

- [ ] **Host names per proxy.** `topology validate` names a proxy for every public URL. The
      admin UI of each proxy lists exactly the hosts its node serves; no name is on both.
- [ ] **Admin UIs.** Both admin URLs sign in through Keycloak (each has its own callback in
      the realm client `oauth2-proxy`).
- [ ] **No detour.** The chat on B loads and streams through B's proxy;
      `docker logs <project>-link-gateway-1` on A shows no session for `librechat`.
- [ ] **Firewall.** `topology firewall` lists no `librechat`, `papaia-manager` or `qdrant` from
      edge to internal. Close the edge-to-internal link rule: the chat still works.
- [ ] **Add-ons on B.** MediaWiki, n8n (with `dmz-edge` for n8n, whose Keycloak must share
      its node) and Paperless install with `--node=internal` and are reached by their host
      names through B's proxy.
- [ ] **Operations.** `status` and `doctor` list `nginx-proxy-manager` on both nodes;
      `backup` holds the proxy data of both; `restore --only=node:edge` and
      `restore --only=node:internal` bring back each proxy's hosts and certificates.
- [ ] **Moving a name.** Add `ingress: {chat.<test domain>: edge}` to the topology in
      `deployment.yaml`, run `start`: the chat's host is removed from B's proxy, created on A's,
      and `topology firewall` lists `librechat:3080` from edge to internal again.

## Third pass: an inference host from the gateway's node

Run this pass on the installation of the first one, once with agentgateway and once with
LiteLLM (`--model-gateway=litellm`), with a model server that only A may reach. Declare it in
`PAPAIA_MODEL_TRUSTED_ENDPOINTS`, add overlay entries for a chat, an embedding and a rerank
model ([model-gateway.md](model-gateway.md#an-inference-host-of-your-own)) and run `start`.

- [ ] **Answers.** A chat, an embedding and a rerank request are answered by the model server.
- [ ] **Firewall.** `topology firewall` lists the model server with A as the source. With only
      that rule opened, and none from B, the requests still answer.
- [ ] **Nothing else.** On A,
      `docker exec <project>-papaia-egress-1 python3 -c "import urllib.request as u; u.build_opener(u.ProxyHandler({'https': 'http://egress-<gateway>:3128'})).open('https://example.org/', timeout=10)"`
      fails with `403`, and the container's log holds the line `denied` with `not_allowed`.
      From a container on A other than the gateway and the exit the name `egress-<gateway>`
      does not resolve.
- [ ] **Doctor.** With the model server stopped, `doctor` on B names it under
      `model_endpoints`, as the answer of node A.
- [ ] **Protected names.** With the model server declared at a private address, add a system to
      `security/protected-hosts.yaml` by its address and by a name that B resolves and A does
      not, and run `start`: the requests are refused (`denied` with `blocked_address` in the log
      of the exit on A). With that system listed by its address only, and `start` again, they
      answer.
- [ ] **Company CA.** With a certificate of a company CA on the model server:
      `setup --ca-bundle=FILE`, `start`, restart the gateway's container on A. The requests
      answer and `doctor` passes.
- [ ] **Removal.** With the declaration and the entries removed, `start` removes
      `papaia-egress` from A.

## Report

Post it as a comment on the validation issue.

```markdown
## Two-node validation — <date>

**Decision:** go | no-go

| Check | Result | Evidence |
|---|---|---|
| Sign-in across the boundary | confirmed / refuted / blocker | ... |
| ... | | |

**Confirmed assumptions:** ...
**Refuted assumptions:** ...
**Blockers:** ...
**Effort estimate for the follow-ups:** ...
```

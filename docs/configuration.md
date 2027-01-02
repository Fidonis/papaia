# Configuration

## Configuration files

papAIa is configured through environment variables spread over two levels:

- **`src/.env`** — stack-wide configuration: profiles, network, public URLs, the
  shared OIDC settings, and the external port allocation.
- **`src/<area>/<service>/.env`** — everything only one service cares about.

Each location ships an `.env.example` that is the source of truth for the variables
available there. Both are gitignored; `tools/papaia-ctl setup` generates them, and a
canonical copy lives under `$PAPAIA_CONFIG_DIR`.

The rule for deciding where a variable belongs: **the root file holds what the stack as
a whole needs** — anything read by more than one service, plus port allocation and
public base URLs, which are stack-wide concerns even when a single service consumes
them. Everything else lives with its service.

Configuration files such as `librechat.yaml` are changed through the customer overlay in
`$PAPAIA_CONFIG_DIR/overlay/` ([architecture, section 13](./architecture.md#13-customer-overlay--3rd-render-layer)).
A worked example is [Parallel Search MCP in LibreChat](./parallel-search-mcp.md), an opt-in
hosted web search.

## How a variable reaches a container

This is the least obvious part of the layer, and it matters when adding a variable.
There are four independent paths:

| Path | Mechanism | Where the value is read from |
|---|---|---|
| 1 | Compose interpolation — `${VAR}` in a `docker-compose.yml` | `src/.env` **merged with** the `.env` of the directory the file is `include:`d from |
| 2 | `env_file: ./.env` — the container's process environment | only that service's `.env` |
| 3 | Application-level expansion — `${VAR}` inside `librechat.yaml` or `searxng/settings.yml` | the container's process environment, i.e. path 2 |
| 4 | Realm baking — `${env.VAR}` in the Keycloak realm template | `$PAPAIA_CONFIG_DIR/.env` + `$PAPAIA_CONFIG_DIR/infra/keycloak/.env` |

Path 1 is why a service-level variable can be interpolated at all: the root
`docker-compose.yml` pulls each service in with `include:`, and Compose merges that
directory's `.env` into the interpolation scope. A variable in service A's `.env` is
still invisible to service B — anything shared must live in the root file.

Paths 1 and 2 can collide. A variable delivered through `env_file:` must **not** also
appear in the same service's `environment:` block: `environment:` wins, and it resolves
through path 1, which may not know the variable — blanking a value that was correctly
set. `LOCALAI_OIDC_CLIENT_SECRET` is the live example; both
`src/ai/localai/docker-compose.yml` and `src/ai/localai/.env.example` carry a warning.

Every `${VAR}` a compose file interpolates must be documented in the `.env.example`
next to it, even when it has an inline `:-` default.

## Root variables

| Variable | Purpose |
|---|---|
| `PAPAIA_VERSION` | Platform version, stamped by setup — do not edit |
| `COMPOSE_PROJECT_NAME` | Compose project name; keeps parallel environments apart |
| `COMPOSE_PROFILES` | Active Compose profiles — the enabled module set |
| `DOCKER_NETWORK` | Name of the shared bridge network |
| `PAPAIA_PROJECT` | Mirrors `COMPOSE_PROJECT_NAME` under a key Compose does not special-case; scopes add-on Seam-1 networks per deployment (`${PAPAIA_PROJECT:-papaia}-<addon>-net`) |
| `PAPAIA_CONFIG_DIR` | Absolute host path holding all generated state and operator-editable config |
| `PAPAIA_GATEWAY_FORWARDS_REMOVED` | With an own reverse proxy (`external_proxy`) on agentgateway: `true` once the operator has confirmed that none of its forwards reaches the gateway inside the installation (`setup --gateway-forwards-removed`, or the answer yes of `upgrade`). Without it `setup` refuses the switch to agentgateway and `doctor` warns ([model gateway](./model-gateway.md#the-public-address)). Emptied on the way back to LiteLLM |
| `PAPAIA_MODEL_GATEWAY_URL` | Where the services and add-ons send model calls. Commented out as shipped: `http://model-gateway:4000`; a node of a distributed installation gets `http://litellm:4000` in its bundle ([the name of the gateway](./model-gateway.md#the-name-of-the-gateway)) |
| `PAPAIA_WORKSPACE_DIR` | Parent directory containing the papaia checkout and add-ons. Stamped by setup only when the checkout's directory is named `papaia` (papaia-manager imports `lib.*` from `${PAPAIA_WORKSPACE_DIR}/papaia/tools`); under another name the placeholder `/srv/papaia/workspace` stays, so set it by hand to a directory whose entry `papaia` is the checkout and pass `--backup-dir` (README, papaia-manager, "Host requirements") |
| `PAPAIA_BACKUP_DIR` | Directory `papaia-ctl backup` writes to; derived by setup as `$PAPAIA_WORKSPACE_DIR/backup` unless `--backup-dir` was passed. A backup only runs once the directory was confirmed with `papaia-ctl backup target init`. It must exist before `start`: the audit store keeps its signed chain heads in `audit-heads/` there |
| `PAPAIA_AUDIT_RETENTION_MONTHS` | Months the audit store keeps events, 6 to 36, default 12 ([audit.md](audit.md#retention)) |
| `PAPAIA_AUDIT_SIEM_TARGET`, `_PEN`, `_IDENTITY`, `_BASIS` | SIEM export of the audit store; empty target: none ([audit.md](audit.md#siem)) |
| `PAPAIA_AUDIT_OUTBOX_WARN_MINUTES` | Optional. Minutes a row may wait in an audit outbox of the host (model gateway, `papaia-ctl`) before `doctor audit_outbox` warns, 1 to 10080, default 60 ([audit.md](audit.md#rows-papaia-audit-refuses)) |
| `PAPAIA_RECERTIFICATION_DAYS` | Optional. Days after which a confirmed row of the permission report is due again, 30 to 730, default 180 ([permission-report.md](permission-report.md#recertification)) |
| `PAPAIA_BACKUP_RECIPIENTS` | Public age keys every backup archive is encrypted to (`NAME:age1...`, comma-separated); empty means `backup` refuses to run. Set with `papaia-ctl backup keys generate` or `backup recipients add` |
| `PAPAIA_ERASURE_MIRROR_DIR` | Optional. Folder in a second place (a mounted share outside the house) that every backup copies the erasure journal to; `restore` and `recover-snapshot` read the union. An absolute path outside the backup target; empty: no mirror. Set with `papaia-ctl backup mirror --erasure-mirror=PATH\|none` ([wiederherstellung.md](de/wiederherstellung.md#kopien-außer-haus)) |
| `PAPAIA_OFFSITE_RETENTION_DAYS` | The longest time a copy of the backup target is kept outside the house, 0 to 3650 days, default 90; the mirror keeps journal entries at least this long plus 30 days. Set with `papaia-ctl backup mirror --offsite-retention=DAYS` |
| `PAPAIA_PROFESSIONAL_SECRECY` | `true`: the installation works under professional secrecy; the knowledge map then records no routing telemetry unless `KM_TELEMETRY_RETENTION_DAYS` is set. Default `false`. While the profile `knowledge-map` is on, a value other than `true`, `false` or empty stops the render ([knowledge map](knowledge-map.md#refinement-and-telemetry)) |
| `UID` / `GID` | Host ownership for bind-mounted files (Linux only) |
| `HOST_IP` | Bind address of the edge ports and, with direct port access, of the core ports — the network layer |
| `INGRESS_HTTP_EXT_PORT` / `INGRESS_HTTPS_EXT_PORT` | Host ports of the edge proxy (`internal_nginx`), default 80/443; bound to `HOST_IP` |
| `INGRESS_HOST_IP` | Bind address of the edge ports only; empty falls back to `HOST_IP`. Set per node of a distributed installation |
| `INGRESS_DOMAIN` | Domain of the web interfaces (`<name>.<domain>`) when it differs from the one of `PAPAIA_HOST`; empty for a local installation, which uses `<name>.<env>.papaia.localhost` |
| `INGRESS_APP_DOMAIN` | Second domain of the app host (host key `apps`), a site of its own; locally `<env>.papaia-apps.localhost`. The edge refuses writes whose `Origin` is a host of it or of `apps.<domain>` (README, "Studio app hosts at the edge") |
| `INGRESS_HOST_<KEY>` | Renames an interface's host key to another single DNS label |
| `PAPAIA_HOST` | Public base URL of the server — the application layer |
| `AUTH_HOST` | Public Keycloak URL; ends up in token `iss` claims |
| `AUTH_PROVIDER` | `internal_keycloak` or `external_oidc` |
| `OIDC_ISSUER` | Issuer URL used for token validation |
| `OIDC_SCOPES` | Scopes requested by the oauth2-proxy sidecars |
| `OIDC_AUTH_URL` | Browser-facing login redirect |
| `OIDC_TOKEN_URL` | Server-side token exchange (internal Docker DNS) |
| `OIDC_JWKS_URL` | Server-side JWKS fetch (internal Docker DNS) |
| `OAUTH2_PROXY_EXT_PORT` | Host port of the standalone forward-auth proxy with direct port access only |
| `OAUTH2_PROXY_PUBLIC_URL` | Browser-facing URL of the forward-auth proxy (its sign-in callback), derived by setup: `oauth2.<domain>` on the edge and behind an external proxy (no port), `PAPAIA_HOST:OAUTH2_PROXY_EXT_PORT` with direct port access only; a value set by hand is kept in every mode |
| `OAUTH2_PROXY_CLIENT_ID` | OIDC client ID shared by all three sidecars |
| `OAUTH2_PROXY_CLIENT_SECRET` | Matching client secret (generated) |
| `OAUTH2_PROXY_COOKIE_SECRET` | Session cookie key, 32 bytes base64 (generated) |
| `OAUTH2_PROXY_COOKIE_SECURE` | Re-derived every run from the `PAPAIA_HOST` scheme |
| `REVERSE_PROXY_PROVIDER` | `internal_nginx`, `external_proxy` or `no_proxy` |
| `*_EXT_PORT` | Host ports of the core services with direct port access only (`no_proxy` or `--allow-direct-port-access`, written to the generated `overrides/docker-compose.direct-ports.override.yml`); behind the edge no core service publishes a port |
| `LITELLM_PUBLIC_URL` | Browser-facing LiteLLM URL, derived by setup. The gateway receives it as `PROXY_BASE_URL` and builds the callback of its UI sign-in from it (`<URL>/sso/callback`, the same address as `GENERIC_REDIRECT_URI`) |
| `AGENTGATEWAY_PUBLIC_URL` | Browser-facing URL of agentgateway's administration UI (profile `agentgateway`), derived by setup; empty, the UI is off ([model gateway](model-gateway.md#administration-ui)). While agentgateway serves, the public address of the models under `/v1` ([model gateway](model-gateway.md#the-public-address)) |
| `LOCALAI_PUBLIC_URL` | Browser-facing LocalAI URL, derived by setup |
| `LOCALAI_IMAGE_VARIANT` | LocalAI accelerator image chosen during setup (`cpu`, `nvidia-cuda-12`, `nvidia-cuda-13`, `intel`, `hipblas`, `vulkan`); drives the generated GPU override |
| `PAPAIA_DEFAULT_MODEL` | Model the aliases `papaia-chat` and `papaia-structured` map onto (a `model_name` of LiteLLM's model list). `setup --local-ai` names the shipped default model when it is empty (`qwen2.5-7b-instruct-q4`, or `qwen2.5-7b-instruct-q8` with an accelerator variant), and the render adds its download to LocalAI's list; `--no-local-ai` drops a shipped default. See [model gateway](./model-gateway.md) |
| `PAPAIA_DEFAULT_STRUCTURED_MODEL` | Model the alias `papaia-structured` maps onto; empty, it follows `PAPAIA_DEFAULT_MODEL` |
| `PAPAIA_DEFAULT_EMBED_MODEL` | Model the alias `papaia-embed` maps onto (an embedding model); empty means no `papaia-embed` |
| `PAPAIA_DEFAULT_RERANK_MODEL` | Model the alias `papaia-rerank` maps onto (a reranker, used by the search server of the profile `rag`); empty means no reranking. `setup --local-ai` names the shipped `bge-reranker-v2-m3` when it is empty, and the render adds its download to LocalAI's list; `--no-local-ai` drops the shipped one. See [RAG](./rag.md) |
| `LOCALAI_RUNTIME` | Where LocalAI runs: `container` (default) or `native`, a process on an Apple Silicon Mac with Docker Desktop (ADR 0012); drives the generated runtime override |
| `VOICE_TTS_IMAGE_VARIANT` | Voice TTS accelerator image chosen during setup (`cpu`, `nvidia`, `hipblas`; set via `setup --voice-variant`); drives the generated GPU override, which only materializes while the `voice` profile is active — the image pins live in `src/ai/voice/docker-compose.yml` |
| `NPM_ADMIN_HOST` | Public URL of the Nginx Proxy Manager admin UI |
| `MANAGER_EXT_PORT` | Host port of the manager (profile `manager`) with direct port access only |
| `MANAGER_PUBLIC_URL` | Browser-facing papaia-manager URL, derived by setup — interpolated as `MANAGER_HOST` in `src/manager/docker-compose.yml` |
| `ME_PUBLIC_URL` | Browser-facing URL of Mein Bereich (`me-web`, profile `me`), derived by setup as `me.<domain>` on the edge and behind an external proxy; never a port address, since `me-web` publishes no port ([ADR 0020](adr/0020-mein-bereich-and-the-preference-store-as-core-profile.md)); its overview is the entry page: the main address `https://<domain>/` redirects there (bundled proxy; `papaia-ctl proxy list` names the redirect for an external proxy; [Anmeldung und Einstieg](de/betrieb/anmeldung-und-einstieg.md)). The platform catalog lists Mein Bereich at this address, for the account menu, the brand link and the switcher of every framed module; without an https address it leaves Mein Bereich out. The profile's own settings are under [Mein Bereich variables](#mein-bereich-variables) |
| `QDRANT_EXT_PORT` | Host port of the Qdrant REST API and dashboard (profile `rag`) with direct port access only, on `127.0.0.1` |
| `QDRANT_PUBLIC_URL` | Browser-facing Qdrant URL — the dashboard lives under `/dashboard` |
| `QDRANT_INGEST_EXT_PORT` | Host port of the ingester's REST API and MCP endpoint (profile `rag`) with direct port access only, on `127.0.0.1`; the ingester has no web interface, papaia-manager manages it |
| `WORK_PUBLIC_URL` | Browser-facing URL of the workplace (`work-web`, profile `work`), derived by setup as `work.<domain>` on the edge and behind an external proxy; never a port address, since `work-web` publishes no port. Without an https address the platform catalog leaves the workplace out of the module switcher; the profile's own settings are under [Workplace variables](#workplace-variables) |
| `PAPAIA_COOKIE_DOMAIN` | Domain of the frame cookies `pk_ui` (language, appearance, etag of `prefs`) and `pk_sidebar`, always derived by setup as the common parent domain of `MANAGER_PUBLIC_URL`, `ME_PUBLIC_URL` and `WORK_PUBLIC_URL` (for example `papaia.example.org`), so a change in one module reaches the others at their next page. Every `setup` writes it again; a value set by hand is replaced. Empty, and every module keeps a cookie for its own host, with fewer than two different host names, without one common parent of at least two labels (not `localhost`), for an address, for a registry suffix such as `co.uk` or `duckdns.org`, when it is or lies inside `INGRESS_APP_DOMAIN`, or while Studio's apps share the platform's site (`INGRESS_APP_SINGLE_SITE=true` without a second domain). The manager reads it as `PREFS_COOKIE_DOMAIN`, the workplace as `WORK_COOKIE_DOMAIN` and Mein Bereich as `ME_COOKIE_DOMAIN`; the cookies carry no person and no secret ([#716](https://github.com/Fidonis/papaia/issues/716)) |

The `OIDC_*` endpoint variables are provider-independent: they apply to
`AUTH_PROVIDER=external_oidc` exactly as they do to the bundled Keycloak. Do not
confuse them with the `KC_*` variables in `src/infra/keycloak/.env`, which configure
the bundled Keycloak container itself.

## Manager variables

`src/manager/.env` — everything only the manager container reads, via
`env_file:` (path 2). This is why the role variables live here and not at
root: the compose file never interpolates them, so a root-level copy would
compile but never reach the container.

| Variable | Purpose |
|---|---|
| `MANAGER_OIDC_CLIENT_SECRET` | Keycloak client secret, synced from `KC_MANAGER_CLIENT_SECRET` during setup |
| `MANAGER_SESSION_SECRET` | Signing key for the manager's session cookie (generated) |
| `MANAGER_ADMIN_ROLE` | Realm role granting full access — add-ons, catalogs, jobs and the dashboard |
| `MANAGER_USER_ROLE` | Realm role granting dashboard-only access; admins hold it implicitly |
| `MANAGER_IDENTITY_ADMIN_ROLE` | Realm role that may manage the realm's users and roles (the Users page); `papaia-admin` by default, which carries Keycloak's user and role administration rights ([ADR 0006](adr/0006-manage-accounts-with-the-signed-in-users-token.md)) |
| `MANAGER_DEFAULT_LOCALE` | Optional. Language of the interface for an account that has not chosen one and whose browser asks for none the manager ships (`de`, `en`); anything else means `en`. Every account picks its own language in the account menu |
| `LITELLM_URL` | Optional. Where the manager reaches LiteLLM's HTTP API for the Models & Usage page (default `http://litellm:4000`, on the stack network). The page only reads; the master key is read from `ai/litellm/.env` at request time and is not a setting |
| `KNOWLEDGE_MAP_URL` | Optional. Where the manager reaches the admin API of the knowledge-map server for the AI map page (default `http://knowledge-map-mcp:8200`, on the stack network). Its bearer `KM_ADMIN_TOKEN` is read from `ai/knowledge-map/.env` at request time and is not a setting |
| `LOG_LEVEL` | Manager application log level |

## RAG variables

`src/ai/rag/.env` (profile `rag`). The host ports of the two published services and the
public Qdrant URL are root variables, see above. `qdrant` and `qdrant-mcp` take their values only
through `environment:`; `qdrant-ingest` additionally receives the whole file through
`env_file:` (path 2), because operators may append `QI_SECRET_<NAME>` keys for their own
sources. A key that `qdrant-ingest` already gets from its `environment:` block therefore
must not be set in this file.

| Variable | Purpose |
|---|---|
| `QDRANT_JWT_SECRET` | Qdrant's api-key and the signing secret of the per-request tokens `qdrant-mcp` derives (generated). papaia-manager stores it, encrypted, as the api-key of the connection `default` to `http://qdrant:6333`. |
| `QDRANT_MCP_EMBEDDING_API_KEY`, `QI_EMBEDDING_API_KEY` | LiteLLM key for embedding calls, synced from `LITELLM_MASTER_KEY` during setup |
| `QI_API_TOKEN` | Static bearer token of the ingester's REST API (generated); papaia-manager uses it to start and follow runs |
| `QI_CONNECTIONS_SECRET` | Encrypts the Qdrant api-keys stored in `connections.yaml` and the source credentials stored in `secrets.yaml` (generated) |
| `QDRANT_MCP_OIDC_JWKS_CACHE_TTL`, `QDRANT_MCP_QDRANT_JWT_TTL`, `QDRANT_MCP_RBAC_ACL_CACHE_TTL`, `QDRANT_MCP_RBAC_SERVICE_TOKEN_TTL`, `QDRANT_MCP_LOG_LEVEL` | Optional tuning of `qdrant-mcp`, commented out with their defaults |
| `EMBEDDING_META_COLLECTION`, `RBAC_ACL_COLLECTION` | Names of the metadata and the ACL collection, commented out with their defaults `_collection_meta` and `_rbac_acl`. One key each reaches both `qdrant-mcp` and `qdrant-ingest` (as `QI_EMBED_META_COLLECTION` and `QI_RBAC_ACL_COLLECTION`, which are set by the compose file and therefore not to be set here). Renaming on an installation with data moves nothing, see [`src/ai/README.md`](../src/ai/README.md#renaming-the-system-collections). |
| `QI_OIDC_OPERATOR_ROLE` | Not configurable: fixed to `qdrant-ingest-operator` in the compose file, because the realm template, `keycloak_role_sync` and the `papaia-admin` composite name that role |
| `QI_LOCAL_MOUNT` | Document directory for local sources, interpolated in the compose file |
| `QI_TIKA_HEAP`, `QI_TIKA_MEM_LIMIT` | Heap of each JVM of the Tika server (default `2g`; the server and its four parsers) and the memory limit of its container (default `6g`). The heaps together can exceed that limit, so a higher heap needs a higher limit. The server also reads files for the workplace, so both apply without the profile `rag` ([extraction](extraction.md)) |
| `QI_*` | Every other ingester setting (scheduling, extraction, embedding batches, metrics) is read straight from this file; the list is in the `qdrant-ingest` repository's `docs/operations.md` |

## Voice variables

`src/ai/voice/.env` (profile `voice`). All services take their values only through
`environment:` interpolation (path 1), so a profile switched on by hand before `setup` has
run still starts — but not usably: `VOICE_API_KEY` has no inline default, and with an empty
key the STT engine treats the empty string as the required bearer key and refuses every
request (the TTS engine never authenticates at all, see ADR 0011). The STT healthcheck fails
on the missing key on purpose — an engine that can serve nobody must show up as unhealthy,
not as fine — so run `setup` to seed the key. The TTS server is configured through the
rendered `ai/voice/chatterbox.yaml`, not through variables, and the accelerator image choice
(`VOICE_TTS_IMAGE_VARIANT`) lives in the root `.env` above, not here.

| Variable | Purpose |
|---|---|
| `VOICE_API_KEY` | Bearer key the STT engine requires on every request (generated); synced to `ai/litellm/.env`, where the LiteLLM route reads it as `os.environ/VOICE_API_KEY` |
| `VOICE_STT_MODEL` | The faster-whisper model the init container installs, commented out with its default. Must stay equal to the id the LiteLLM route `voice-stt` sends (overlay on `ai/litellm/config.yaml`) |
| `VOICE_STT_COMPUTE_TYPE` | faster-whisper quantization, commented out with its default `int8` |
| `VOICE_STT_CPU_THREADS` | CPU threads for transcription; `0` (default) uses all cores — cap it on a host that shares cores with LLM inference |
| `VOICE_STT_MODEL_TTL` | Seconds an idle model stays loaded (default 300; `-1` never unloads) |
| `VOICE_STT_LOG_LEVEL` | One of debug, info, warning, error (default `info`) |
| `VOICE_STT_HEALTHCHECK_START_PERIOD`, `VOICE_TTS_HEALTHCHECK_START_PERIOD` | Grace periods before the containers count as unhealthy; raise the TTS one on a slow line (first start downloads ~3.2 GB) |
| `VOICE_TTS_MEM_LIMIT` | Hard memory ceiling of the TTS container (default `8g`); the loaded model stays resident at ~4-6 GB |

## Mail relay variables

`src/infra/smtp-relay/.env` (profile `smtp`), written by `papaia-ctl setup --smtp` and kept on
every re-run. The compose file reads every key through `${VAR}` interpolation (path 1) and has a
default for each, so a profile switched on by hand before `setup` has run starts a relay that
cannot deliver anywhere and sends nothing. An empty `SMTP_RELAY_UPSTREAM_HOST` means "not
configured".

| Variable | Purpose |
|---|---|
| `SMTP_RELAY_UPSTREAM_HOST`, `SMTP_RELAY_UPSTREAM_PORT` | The mail server the relay forwards to: host name or IPv4 address, and its port (587 for `starttls`, 465 for `tls`, 25 for `none`) |
| `SMTP_RELAY_UPSTREAM_SECURITY` | `starttls`, `tls` (implicit TLS) or `none`. The first two verify the server's certificate against the system CAs; `none` allows no login |
| `SMTP_RELAY_UPSTREAM_USER` | Login at the mail server. Empty: the server needs none |
| `SMTP_RELAY_FROM_ADDRESS` | The address the mails are sent from. Keycloak's `from` |
| `SMTP_RELAY_FROM_NAME`, `SMTP_RELAY_FROM_HEADER` | Derived by setup from the name of the installation (`name` in `overlay/platform/branding.yaml`) and the sender address — do not edit. The name is Keycloak's `fromDisplayName`; the header is the `From` the relay writes into every mail |
| `SMTP_RELAY_SENDER_DOMAINS`, `SMTP_RELAY_TLS_LEVEL`, `SMTP_RELAY_TLS_WRAPPER` | Derived by setup from the sender address and the security mode — do not edit |
| `SMTP_RELAY_PASSWORD_REV` | Raised by setup whenever the password changes, so that Compose recreates the relay (it reads the password file once, at start) |
| `SMTP_RELAY_ALLOWED_CLIENTS` | Optional, commented out. The networks allowed to send, comma separated; the default is the private IPv4 ranges Docker hands out, with `PAPAIA_SUBNET_POOL` the pool. Set here or in the root `.env`, the list is kept as it is ([network.md](network.md)) |

The upstream password is not a variable. `setup` keeps it in
`$PAPAIA_CONFIG_DIR/infra/smtp-relay/upstream-password` (mode 0600, empty when the mail server
needs no login) and the relay mounts that file read-only. An `.env` file is written without
quotes and Compose reads `$` and ` #` in it, so a password stored there would not survive; a file
keeps it byte for byte. A non-interactive `setup` takes it from the environment variable
`PAPAIA_SMTP_PASSWORD`, which is not a stack variable and is removed from the process environment
as soon as it has been read. The file is written only after the whole setup has passed its checks:
a refused `setup` leaves the stored password as it was.

## Mein Bereich variables

`src/infra/me/.env` (profile `me`, [ADR 0020](adr/0020-mein-bereich-and-the-preference-store-as-core-profile.md)),
a mandatory component: every `papaia-ctl setup` switches it on, and `--no-me` is refused (see
[Mein Bereich in the README](../README.md#mein-bereich-me)). Its settings and its data are never
reset or deleted (`module-purge --module=me` is refused), so the three generated values keep the
preferences in `prefs-pgdata` readable. The compose file reads every key
through `${VAR}` interpolation (path 1); `python -m lib.me_profile check` keeps this file, the
compose file and the variables the image reads in step. The browser address is
`ME_PUBLIC_URL` in the root `.env` (above).

| Variable | Purpose |
|---|---|
| `ME_OIDC_CLIENT_SECRET` | Generated. Secret of the confidential client `papaia-me`, which signs the person in and exchanges the person's token per module |
| `ME_SESSION_SECRET` | Generated. Signing key of the session cookie, at least 32 bytes |
| `PREFS_DB_PASSWORD` | Generated. Password of `prefs-db`; it reaches `prefs` and `prefs-db` as a secret file under `/run/secrets`, never as a variable of either service. `papaia-ctl` writes it to `infra/me/secrets/prefs-db-password` (folder mode 0700) before every start: `prefs` runs read-only, and Compose takes no `environment:` secret for a read-only service |
| `ME_OIDC_LOGOUT_URL`, `ME_OIDC_INTERNAL_ISSUER` | Sign-in details beyond the shared `OIDC_*` variables. Empty: derived from the issuer (end-session endpoint, back channel on the issuer itself) |
| `ME_OIDC_SCOPE` | Scopes of the sign-in (default `openid profile`) |
| `ME_ACCOUNT_URL` | Account page of the sign-in service, a plain https link; set with `papaia-ctl setup --me-account-url=URL`, kept on later runs. Empty: `<issuer>/account`, the account console of a Keycloak realm. With an external identity provider whose issuer is no Keycloak realm, setup warns while it is empty |
| `ME_SECURITY_PROFILE` | Empty follows `PAPAIA_SECURITY_PROFILE`; `kritis` turns off plain-http module calls of the area even under `standard`. Stricter than the platform only |
| `ME_MODULE_TIMEOUT` | Seconds after which a module that does not answer is shown as unreachable (default 2) |
| `ME_EXPORT_TIMEOUT`, `ME_EXPORT_MAX_BYTES` | Time limit in seconds and size limit in bytes of one module's part of an export (defaults 10 and 16777216) |
| `ME_MODULE_PORT` | Port of a module's API when its declaration names none (default 8080) |
| `ME_DEFAULT_LANG` | Language of the area for a person without a saved language: `de` or `en` (default `de`) |
| `ME_INSTALLATION_NAME` | Name of the installation in page titles while the catalog carries no branding, at most 60 characters. Empty: the name the image ships |
| `ME_LOG_LEVEL` | Log level of `me-web`: `DEBUG`, `INFO`, `WARNING` or `ERROR` (default `INFO`); its own name, apart from the manager's log level |
| `PREFS_DEFAULT_TIME_ZONE` | Time zone of a person who never saved one (default `Europe/Berlin`). `me-web` gets the same value, the time zone its "Auf Standard zurücksetzen" writes |
| `PREFS_DEFAULT_CHANNEL` | Notification channel of a person who never saved one: `mail` or `chat_window` (default `mail`) |
| `PREFS_DISABLED_CHANNELS` | Notification channels switched off for the installation, comma-separated: `chat_window`, `mail`. Empty (default): both on. Switch `mail` off while the installation has no mail relay; a person then cannot choose it. `python -m lib.me_profile check` refuses a name the store does not know |
| `PREFS_LANG` | Language of the store's messages: `de` or `en` (default `de`) |
| `PREFS_SMTP_HOST`, `PREFS_MAIL_FROM`, `PREFS_INSTALLATION_NAME`, `PREFS_NOTIFICATIONS_URL` | Derived by setup and by every `start` — do not edit. The test message by mail of the page "Benachrichtigungen": with the profiles `me` and `smtp` on, the relay `smtp-relay` (port 587, fixed in the compose file), the relay's sender address (mail relay variables, above), the name of the installation (the one the relay writes into `From`) and the https link `<ME_PUBLIC_URL>/notifications` for the footer. Without `smtp` all four are empty and the mail test answers that the mail exit is not set up. Without an https `ME_PUBLIC_URL` (plain http, `no_proxy`) the link is empty: `prefs` starts with the mail channel off and reports `no_address`. A sender address outside the relay's sender domains, an https `ME_PUBLIC_URL` that is no plain link or a name `prefs` cannot send under stops setup and `start` with the variable named |

`prefs` hands a test mail to `smtp-relay:587` on `papaia-net` as plain SMTP without a
login; it holds no credential of a mail server, and the relay's sender domain check and its
`From` rewrite apply to the test mail as to every other mail. In a distributed installation
whose relay runs on another node than the controller (the preset `dmz-split` puts it at the
edge), the controller's link gateway carries the name `smtp-relay` and passes port 587 over
the mutual-TLS link to the relay's node, as it already does for Keycloak's password reset
mail; `topology firewall` lists `smtp-relay:587` on the controller's link to that node.

Set in the compose file, not in `.env`: `me-web` reaches `prefs` at `http://prefs:8080`
and reads the audit reads of its page "Aktivität" from `papaia-audit` at
`https://papaia-audit:8443` (on `papaia-audit-ingest-net`) over mutual TLS with the source
certificate of `papaia-me`: the folder `infra/audit/clients/papaia-me` that `start` fills
while the profile `me` is on and the certificate there is missing or unusable (`papaia-ctl
audit cert papaia-me` rotates it, docs/audit.md) and `prefs` delivers its audit rows with.
Mein Bereich is one audit source with one outbox in `prefs-db`: `me-web` signs its own
`papaia.audit/1` rows with the key of that certificate and hands them to `prefs` before it
answers; `prefs` checks the signature with the same certificate and delivers them with its
own rows. `me-web` does not start when the key in the folder does not load or does not
match the certificate, and answers a request with an error when `prefs` does not take its
rows.

The volume `prefs-pgdata` belongs to the module `me` in a backup
(`papaia-ctl restore --only=module:me`).

## Text extraction variables

Root `.env` (profile `work`), read by `papaia-extract` ([extraction](extraction.md)). Empty
values mean the default; a value out of range stops the start of the service.

| Variable | Purpose |
|---|---|
| `EXTRACT_MAX_BYTES` | Largest file in bytes (default 20971520, at most 104857600) |
| `EXTRACT_MAX_PAGES` | Most pages of a PDF (default 500, at most 1000) |
| `EXTRACT_MAX_OCR_PAGES` | Most pages of a PDF that have to be read by OCR (scans), and most pages of a TIFF (default 50, at most 200) |

The workplace receives the address as `WORK_EXTRACT_URL=http://papaia-extract:8000`, set in
its compose file.

## Workplace variables

`src/infra/work/.env` (profile `work`), the workplace papaia-work: a mandatory component like
Mein Bereich. Every `papaia-ctl setup` switches it on, and its settings and its data are never
reset or deleted (`module-purge --module=work` is refused), so the generated values keep the
database `work-pgdata` and the stored mail and tool credentials readable. The compose file
reads every key through `${VAR}` interpolation (path 1). The browser address is
`WORK_PUBLIC_URL` in the root `.env` (above).

The presets the workplace offers are not set here: add-ons declare them, and the operator
places one file per preset in `$PAPAIA_CONFIG_DIR/overlay/platform/presets/`. The compose
file points the workplace at the rendered `platform/presets.json` (`WORK_PRESETS_FILE`), see
[architecture, "Workplace presets"](./architecture.md#workplace-presets-platformpresetsjson).

| Variable | Purpose |
|---|---|
| `WORK_SECRET_KEY` | Generated. Signing key of the session cookie |
| `WORK_OIDC_CLIENT_SECRET` | Generated. Secret of the confidential client `papaia-work`, which signs the person in and exchanges the person's token per target |
| `WORK_DB_PASSWORD` | Generated. Password of `work-db`; the database was created with it |
| `WORK_MAIL_CREDENTIALS_KEY`, `WORK_MCP_CREDENTIALS_KEY` | Generated, each at least 32 characters. Encrypt the passwords and tokens of mail accounts, and the provider tokens, personal keys and client secrets of MCP servers. Comma-separated keys rotate: the first encrypts, all decrypt |
| `WORK_LITELLM_API_KEY` | Written by `papaia-ctl model-keys sync` on every `start` — do not edit. The workplace's own key of the model gateway, limited to the aliases its declaration needs (`papaia-chat`, and `papaia-embed` where the gateway has that route) and the models of `WORK_EXTRA_MODELS`; never the master key ([model gateway](model-gateway.md)) |
| `WORK_VOICE_STT_MODEL`, `WORK_VOICE_TTS_MODEL` | Written by `papaia-ctl model-keys sync` — do not edit. The speech routes of the gateway the workplace's key holds while the profile `voice` is on (`voice-stt`, `voice-tts`); empty, the workplace shows no button to dictate or to read aloud ([model gateway](model-gateway.md)) |
| `WORK_VOICE_TTS_VOICE_DE`, `WORK_VOICE_TTS_VOICE_EN` | The voice an answer is read in, by the language of the interface. Empty: `Karlsson.wav` and `Emily.wav` of the shipped speech engine. A speech route elsewhere takes the names of its provider |
| `WORK_INSTALLATION_NAME` | Name of the installation without a platform catalog, also on the page after signing out; 1 to 60 visible characters. Empty: `papaia`, the name the image ships |
| `WORK_TIME_ZONE` | Time zone the workplace shows dates in until a person picks one in Mein Bereich (default `Europe/Berlin`) |
| `WORK_EXTRA_MODELS` | Further models the workplace may use besides `papaia-chat` (comma-separated model names of the gateway, each starting with `papaia-`). `start` adds them to the workplace's key and refuses a name that is no chat model of the gateway ([further models](model-gateway.md#further-models-of-the-workplace)). Empty: `papaia-chat` only |
| `WORK_MODELS`, `WORK_DEFAULT_MODEL` | Models offered in the workplace (comma-separated aliases of the gateway) and the one a new conversation starts with. Empty: every model the key may use, starting with `papaia-chat` while `WORK_EXTRA_MODELS` names models. A `WORK_MODELS` list must name those models too |
| `WORK_PARTNER_NAME` | Name of the default conversation partner (default `papaia`) |
| `WORK_TEXT_DATA_CLASS`, `WORK_FILE_DATA_CLASS` | Data class of what a person types (messages, personal notes) and of uploaded files and tables, sent with every model request in `x-papaia-data-class` (papaia-work 0.6.0 and later). Not set or empty: `internal` for text, `professional_secret` for files ([the workplace in the model gateway](model-gateway.md)). A value off the scale stops the start of `papaia-work-bff` |
| `WORK_INPUT_DATA_CLASS` | The one setting for text and files of earlier releases: where set, it applies to each of the two that is not set itself. A papaia-work before 0.6.0 reads only it, a later one takes it for conversations that carry no class of their own (`professional_secret` while not set). A value off the scale stops the start of `papaia-work-bff` |
| `WORK_MAIL_DATA_CLASS` | Data class of mail, sent the same way (default `professional_secret`) |
| `WORK_RETENTION_DAYS` | Retention period of the workplace in days (default 0: none; papaia-work 0.6.0 and later). Conversations and analyses without activity for longer are deleted for good with their files and tool results, from a minute after the next start on also those that exist already; mail accounts, settings and connections stay. Opening or reading is no activity, and a person cannot exempt a conversation. The workplace states the period and marks what goes within a week |
| `WORK_FILE_SEARCH` | Search in attached files, from papaia-work 0.6.0 on: `on` (default) starts new conversations with it, `off` offers it nowhere, a long file is cut and the key of the workplace holds no `papaia-embed` |
| `WORK_ANALYSIS_MAX_BYTES`, `WORK_ANALYSIS_MAX_ROWS` | Largest upload of an analysis in bytes and most rows per file (defaults 10485760 and 20000; `work-web` takes at most 12 MB) |
| `WORK_TOOL_CHOICE` | The automatic choice of tool servers for each question, one model request more each time: `on` (default) or `off`, for everybody. This and the five settings below are read from papaia-work 0.6.0 on |
| `WORK_CALCULATION_TOOLS` | The calculation tools of the workplace: `on` (default) starts new conversations with them, `off` offers them nowhere |
| `WORK_OWN_PRESETS` | Whether people may write presets of their own, visible to them only (default `true`). `false`: none can be created or used; the existing ones are kept and can be listed, deleted and exported |
| `WORK_TURN_TOKEN_BUDGET` | Tokens (prompt and answer) all model calls of one answer may use before no further tool runs and the model writes its answer. `0` (default): no limit |
| `WORK_FILE_MAX_BYTES` | Largest file of a conversation in bytes (default and highest value 20971520, 20 MiB; with more the workplace does not start). A lower `EXTRACT_MAX_BYTES` of the text extraction applies as well |
| `WORK_FILES_PERSON_MAX_BYTES` | What the files of one person and their text may take in `work-db`, in bytes (default 209715200, 200 MiB). A lower value deletes nothing; it stops further uploads |
| `WORK_MAIL_PORTS`, `WORK_MAIL_HOSTS` | Ports and, optionally, servers people may enter for a mail account (`.example.org` allows every host below it) |
| `WORK_MAIL_ALLOW_PRIVATE_HOSTS`, `WORK_MAIL_ALLOW_PLAINTEXT` | `true` allows a mail server in a private network, and plain connections without TLS (for internal relays only); both `false` by default |
| `WORK_MAIL_MICROSOFT_CLIENT_ID`, `WORK_MAIL_MICROSOFT_CLIENT_SECRET`, `WORK_MAIL_MICROSOFT_TENANT` | outlook.com accounts: the app registration at Microsoft with the redirect URI `<WORK_PUBLIC_URL>/api/v1/mail/oauth/microsoft/callback`. Empty: outlook.com is not offered |
| `WORK_MCP_INTERNAL_HOSTS` | Hosts besides container names without a dot where a person's papaia token may go (comma-separated; `.example.org` allows every host below it) |
| `WORK_KNOWLEDGE_MAP_BINDING`, `WORK_KNOWLEDGE_MAP_URL` | **Experimental**, papaia-work 0.6.0 and later (an earlier workplace ignores them). `true` binds the workplace's tool servers to the [knowledge map](knowledge-map.md): the workplace asks the map (`POST <URL>/api/v1/candidates`, the person's token exchanged for `mcp-knowledge-map`) which servers may be offered for the person and the class of the conversation, and offers nothing else from outside. Default `false`: the map is never called. The URL defaults to `http://knowledge-map-mcp:8200` (an internal service, without `/mcp`) and is required with `true`. Needs the profile `knowledge-map`, papaia-knowledge-map 0.4.0 and the confirmed pairing `papaia-work` -> `mcp-knowledge-map`; costs of switching it on (the class check, servers added by hand, the map's own tools not offered) are in the workplace's documentation, section "Bound to the knowledge map" |
| `WORK_KNOWLEDGE_MAP_AUDIENCE`, `WORK_KNOWLEDGE_MAP_TIMEOUT`, `WORK_KNOWLEDGE_MAP_CACHE_SECONDS`, `WORK_KNOWLEDGE_MAP_FAILURE_SECONDS`, `WORK_KNOWLEDGE_MAP_ALLOW_UNVERIFIED`, `WORK_KNOWLEDGE_MAP_REQUIRE_CLASS_CHECK`, `WORK_KNOWLEDGE_MAP_TEXT_CHARS` | Experimental, with the binding: the map's audience (`mcp-knowledge-map`), seconds a request may take (2), seconds an answer is reused (60), seconds a failure is remembered (10), whether servers the map marks `unverified` and servers added by hand are offered (`false`), whether servers whose class limits the map does not know are left out (`true`) and characters of the map's text per server that go to the model (1600) |
| `WORK_MCP_ALLOW_EXTERNAL` | `true` allows MCP servers outside the installation; they need outgoing internet through the egress (default `false`) |

Set in the compose file, not in `.env`:

- `work-web` forwards documents, `/api` and `/auth` to `papaia-work-bff` at
  `http://papaia-work-bff:8000`, the service add-ons attach to offer their MCP servers.
  Under the security profile `kritis` both listen with their certificates of the platform
  PKI, and `work-web` forwards to `https://papaia-work-bff:8000`, checked against the
  platform CA ([pki.md](pki.md#tls-to-the-module-services)).
- `papaia-work-bff` signs in as `papaia-work` with the roles `work-user` and `work-admin`.
  It reads the installation's MCP servers from the platform catalog
  (`platform/services.json`) and trusts the platform PKI's bundle for them.
- It reads the platform halt from the folder `state/`, read-only ([halt](halt.md)).
- It hands its `papaia.audit/1` rows to `papaia-audit` over mutual TLS with the certificate
  of the audit source `papaia-work` (`infra/audit/clients/papaia-work`, [audit](audit.md)).
- Its module API for Mein Bereich (audience `papaia-work-me`) reads the azp allow-list in
  `security/addon-azp/papaia-work-me/`; while that list is missing, nobody is allowed. What
  Mein Bereich shows of it comes from `src/infra/work/personal-settings.yaml`.
- It takes a person's language, appearance and time zone from `prefs` at
  `http://prefs:8080` (`WORK_PREFS_URL`, the address `me-web` uses; papaia-work 0.3.0 and
  later read it), with the person's token exchanged for `papaia-prefs`. Reading needs the
  pairing `papaia-work` -> `papaia-prefs`; the language and appearance forms of its footer
  and account menu need its effect `w` as well, a write pairing
  ([README](../README.md#workplace-work)). While `prefs` cannot be read, the values in
  `work-db` fill in and the time zone is `WORK_TIME_ZONE`. `WORK_COOKIE_DOMAIN` takes
  `PAPAIA_COOKIE_DOMAIN` while `WORK_PUBLIC_URL` is set, so a change in the workplace or in
  the manager reaches the other at its next page. Empty, the workplace names its changes
  with a cookie of its own host and reads `prefs` again after a minute.
- With an external identity provider, the override of the local CA clears
  `WORK_OIDC_CA_FILE`, so the sign-in trusts the system's roots.

`work-db` runs on `papaia-work-db-net` only (internal, no route out), and no add-on may attach it.
The volume `work-pgdata` belongs to the module `work` in a backup
(`papaia-ctl restore --only=module:work`).

## Connection registry variables

`src/infra/connect/.env` (profile `connect`, [ADR 0021](adr/0021-connection-registry-as-a-core-profile.md)),
written by `papaia-ctl setup --connect`. The profile is off on a fresh install. How to enable,
address and disable it: [Connection registry in the README](../README.md#connection-registry-connect). The compose
file reads every key through `${VAR}` interpolation (path 1).

| Variable | Purpose |
|---|---|
| `CONNECT_OWNER_DB_PASSWORD` | Generated. The owner of the schema; only the one-shot container `connect-migrate` uses it |
| `CONNECT_SERVICE_DB_PASSWORD` | Generated. The registry's own login, with data rights only. Both passwords reach the database as secret files; a new value locks the registry out of its database |
| `CONNECT_PERSON_CLIENTS`, `CONNECT_SERVICE_CLIENTS`, `CONNECT_DELEGATE_CLIENTS` | The OIDC clients whose tokens the registry accepts: as a person, as a service account (`client=service`), or as a gate with the person's own token. Empty in the core; a module that uses the registry names its entries. While the profile `me` is on, `papaia-ctl` adds `papaia-me` to the person clients in a generated override and keeps the value set here; while it is off, `papaia-me` is taken out ([README, Mein Bereich](../README.md#mein-bereich-me)). `papaia-manager` is added the same way while the profile `manager` is on. While the profile `rag` is on and the core's naming register lists `svc-rag-ingest` for `papaia-rag`, `svc-rag-ingest=rag` is added to the service clients (Fidonis/papaia#879) |
| `CONNECT_MANDATE_DAYS` | Days after which a mandate ends unless the person is active. Empty: the registry's default |
| `CONNECT_PERSON_TOKEN_SERVICES` | Services that never use an account without the person's own token. `rag` is added under the same condition as `svc-rag-ingest`, so the ingester reads only the accounts it owns |
| `CONNECT_USE_PERSONS_PER_HOUR` | Brake: a service asking for credentials of more persons within an hour is held until an administrator releases it (default 500, 0 = off) |
| `CONNECT_PROFILE` | `standard` or `kritis`. Empty: `PAPAIA_SECURITY_PROFILE`. It may be stricter than the platform, never weaker |
| `CONNECT_TLS_CLIENT_CA` | The CA whose client certificates every caller needs (default: the platform CA). Empty allows one-sided TLS; `kritis` refuses that |
| `CONNECT_KEY_PROVIDER` | `file` (key files in the volume `connect-keys`, default; refused under `kritis`), `openbao` or `pkcs11`, with the `CONNECT_OPENBAO_*` and `CONNECT_PKCS11_*` settings |

The volumes `connect-db` and `connect-keys` belong to the module `connect` in a
backup and are restored together (`papaia-ctl restore --only=module:connect`); a database
without its keys cannot be read. `papaia-ctl secrets rotate connect/credentials` makes a new
master key active in the running registry and seals every stored credential again; it writes one
`papaia.audit/1` row.

## Egress variables

Root `.env`, read by `papaia-ctl` when it renders `$PAPAIA_CONFIG_DIR/infra/egress/egress.json`
for the single exit `papaia-egress` (profile `egress`, always on; [egress.md](egress.md)). Both
are empty by default: the exit connects directly.

| Variable | Purpose |
|---|---|
| `PAPAIA_EGRESS_UPSTREAM_PROXY` | Corporate proxy behind the exit, `http://host:port` or `http://user@host:port`. A URL with a password, another scheme or no port stops the render |
| `PAPAIA_EGRESS_NO_PROXY` | Comma-separated host names (with their subdomains) the exit reaches directly although a corporate proxy is set |

The password of the proxy user is not a variable: it goes into
`$PAPAIA_CONFIG_DIR/infra/egress/upstream-proxy-password` with mode 0600, which the render
checks. The allow lists come from the add-on manifests (`networks.egress`) and, inside a frame
the manifest declares, the exact hosts in `$PAPAIA_CONFIG_DIR/security/egress-operator-hosts.yaml`;
the protected hosts from `$PAPAIA_CONFIG_DIR/security/protected-hosts.yaml` and the internal
ranges an add-on may reach from `$PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml`.

One switch of the exit lives in `infra/connect/.env`: `CONNECT_M365_PERSONS=direct` puts
`login.microsoftonline.com:443`, and nothing else, on the list of the connection registry. Only
`papaia-ctl` reads it, not the registry ([egress.md](egress.md#the-connection-registry)).

## SQL uplink variable

Root `.env`, read by `papaia-ctl` when a SQL source is configured ([network.md](network.md)).

| Variable | Purpose |
|---|---|
| `PAPAIA_SQL_UPLINK_SUBNET` | Fixed range of the network `<project>-sql-uplink`, the direct route of `mcp-mssql` to the SQL source. A private IPv4 range from /24 to /29 that overlaps no SQL source; empty means `10.255.254.0/29`. The host rules are written for this range |

## Address range variables

Root `.env`, set by `papaia-ctl setup --subnet-pool=CIDR [--subnet-block=N]`
([network.md](network.md#address-range-of-the-networks)).

| Variable | Purpose |
|---|---|
| `PAPAIA_SUBNET_POOL` | Private IPv4 range every network of the installation takes its range from, /8 to /20 for blocks of /24. Empty means Docker's default address pools. `--no-subnet-pool` empties it. |
| `PAPAIA_SUBNET_BLOCK` | Prefix length of one block, 24 to 28; the pool holds at least 16 blocks. Empty means 24. |

## Federation variable

Root `.env`, read by `papaia-ctl` while `$PAPAIA_CONFIG_DIR/security/idp.yaml` exists
([federation.md](federation.md)). Empty by default.

| Variable | Purpose |
|---|---|
| `PAPAIA_OPERATIONS_MAIL` | The operations address. `papaia-lifecycle` sends one warning mail to it through the mail relay (profile `smtp`) when the status sync with the upstream directory fails for longer than 300 s. One address; anything else stops the render. Empty sends no mail; `doctor identity` reports the failure either way |

## Alerting variables

Root `.env`, read by `papaia-ctl checks run` and `doctor alerting`
([alerting.md](alerting.md)). A value out of range is named and its default used.

| Variable | Purpose |
|---|---|
| `ALERT_MAIL_TO` | The addresses the alert mails go to through the mail relay (profile `smtp`), plain addresses separated by commas. Empty (the default) keeps the results in `platform/checks.json` and sends no mail. With it set, `setup` and `upgrade` print how to start the timer (`sudo papaia-ctl checks timer enable`) while none runs, and `doctor alerting` warns |
| `ALERT_REPEAT_HOURS` | Hours after which a persisting problem is mailed again: 1 to 720, default 24 |
| `ALERT_DISK_PERCENT` | The check `core/disk` fails when a measured path (configuration, backup target, Docker's data root) is at least this full: 50 to 99, default 90 |
| `ALERT_CHECKS_DISABLED` | Checks that do not run, as `<add-on>/<id>` or `core/<id>`, separated by commas. Empty: every check runs |

## Model endpoint variable

Root `.env`, read by `papaia-ctl` when it renders LiteLLM's configuration
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own)). Empty by default.

| Variable | Purpose |
|---|---|
| `PAPAIA_MODEL_DATABASE_ROUTES` | Data classes of models registered in LiteLLM's admin interface, comma-separated `<model name>=<class>`, at most `internal`. Without an entry the gateway refuses the requests of virtual keys to such a model. Empty (default): none. Any other value stops the render ([data class of a route](./model-gateway.md#data-class-of-a-route)) |
| `PAPAIA_MODEL_TRUSTED_ENDPOINTS` | Inference hosts of your own outside the stack, comma-separated `https://host[:port]`, or `http://address[:port]` for a private IP address of the LAN (RFC 1918, `fc00::/7`; such a route receives at most `internal`), at most eight. An entry of the LiteLLM overlay may route to them; their keys are `INFERENCE_HOST_<NAME>` in `$PAPAIA_CONFIG_DIR/ai/litellm/.env`. In a distributed installation the route leaves from the node of the model gateway ([distributed](distributed.md#a-declared-inference-host)) |
| `PAPAIA_MODEL_USAGE_RETENTION_DAYS` | Profile `agentgateway`: days its request log is kept, 1 to 3650. Empty (default): 90. Any other value stops the render ([usage and personal data](./model-gateway.md#usage-and-personal-data)) |

## Hosted test model variable

Root `.env`, read by `papaia-ctl` when it renders LiteLLM's configuration
([hosted-test-model.md](hosted-test-model.md)). Empty by default.

| Variable | Purpose |
|---|---|
| `PAPAIA_TEST_EXTERNAL_MODEL` | `1` allows one route of LiteLLM to a model hosted outside the stack, for a test stack with synthetic data only. Any other value: a route outside the stack stops the render |

The key of the hosted model is not a variable of `ai/litellm/.env`: it goes into
`$PAPAIA_CONFIG_DIR/ai/litellm/test-hosted.env` with mode 0600, which no backup archives,
under a name `TEST_HOSTED_<NAME>`; the file holds nothing else.

## Security profile and realm hardening variables

`PAPAIA_SECURITY_PROFILE` in the root `.env` and a variable of `infra/keycloak/.env`,
read by `papaia-ctl` when it renders the realm of a new installation and by
`papaia-ctl realm sync` (every `start`), which applies the same values to an existing
realm through the Admin API without ending any session. The lifetime of offline sessions
is no variable but a setting, see [Delegation lifetime](#delegation-lifetime).

| Variable | Purpose |
|---|---|
| `PAPAIA_SECURITY_PROFILE` | `standard` (default) or `kritis`. Any other value stops the render and the realm sync |
| `PAPAIA_UNVERIFIED_SUITE_ADDONS` | Root `.env`, test installations only. Add-ons with a name of the suite (comma separated) that run from other files than those of a release, such as a development checkout. Empty by default; under `kritis` the add-ons it names are withheld ([architecture](architecture.md), "Names of the suite") |
| `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` | Root `.env`. The longest window in which the bundled proxy serves Keycloak's admin console under `/admin` (`papaia-ctl keycloak-console open`, papaia-manager's *Users* page; [README](../README.md#keycloak-admin-console-window)): 1 to 120 minutes. `0` (the default) refuses every window and ends a running one at the next `start`; refused under `kritis` whatever the value |
| `KC_REALM_ADMIN_PASSWORD` | Password of the realm account `admin` (role `papaia-admin`), generated by setup. The rendered realm gives it to `admin` as a temporary password, to be changed at the first sign-in; unset, `admin` gets no password. A value shorter than 16 characters or a template password stops the render and the realm sync |

### What each security profile means

`PAPAIA_SECURITY_PROFILE` has exactly one definition, `tools/lib/security_profile.py`
([ADR 0022](adr/0022-one-security-profile-for-the-whole-installation.md)). Every part of
`papaia-ctl` asks it, and modules read this variable from the root `.env` instead of a
switch of their own. The table is the same as in that module (a test compares them):

| Setting | `standard` | `kritis` |
|---|---|---|
| Realm `sslRequired` | `external` | `all` |
| Configured public hosts | http or https | https only |
| Offline sessions, idle / max age (days) | default 90 / 180, up to 365 / 365 | default and upper bound 7 / 30 |
| TLS between containers | ends at the reverse proxy; the audit ingest uses mutual TLS with its own CA | as `standard`, and Flow, the assistant, Me, the workplace and the connection registry are reached over TLS of the platform CA; a plain upstream of them is refused at render |
| Platform certificates | issued for every `pki:` request | issued for every `pki:` request |
| Add-on without a `pki:` request | allowed | refused |
| Admin console window at the edge (`papaia-ctl keycloak-console`) | up to `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` (default 0: off) | refused |
| A key of the overlay or override files conflicts with the standard or names what the standard lost (`papaia-ctl doctor overlay_drift`) | warns | fails |
| Web search preselected in a new chat (model specs, `chat.default_tools`) | by default, while its profile is on | only if the operator sets it |
| Web search on in a new conversation of the workplace (`work.web_search_default`) | by default | only if the operator sets it |

The table says what the core enforces today. Under `kritis` an add-on cannot run without
certificates of the platform PKI ([pki.md](pki.md)). The proxy forwards to the interfaces
of Flow, the assistant, Me (`me-web`) and the workplace (`work-web`) with https, checks the
certificate against the platform CA under the service's name and presents its own client
certificate; the catalog gives Flow, the assistant, the workplace's module API
(`papaia-work-bff`) and the connection registry https addresses, so Me calls the assistant
and the workplace over TLS. A module service without a server certificate for the name it is
reached under stops the render ([pki.md](pki.md#tls-to-the-module-services)). Whether
another add-on uses its certificates on its own links is up to the add-on; the other core
services do not use their platform certificates yet.

### Realm settings per profile

| Setting of the `papaia` realm | `standard` | `kritis` |
|---|---|---|
| `sslRequired` | `external` | `all`; every configured host must be `https` |
| Offline sessions: idle / maximum age (maximum age always on) | the delegation lifetime: default 90 / 180 days, up to 365 / 365 | the delegation lifetime: default and upper bound 7 / 30 days |
| Access token lifetime | 240 s | 240 s |
| Refresh tokens | replaced on every use (`revokeRefreshToken`, no reuse) | same |
| Brute-force protection | 5 failures, wait from 60 s rising to 15 min, no permanent lockout | same |
| Username change, self-registration | off | off |

`papaia-ctl realm sync` prints the current offline-session values
(`offline sessions: idle 90 d, max age 180 d (profile standard)`), `--check` the values
the realm has.

Clients: no client has the password grant or the implicit flow; a public client with the
code flow uses PKCE S256. The redirect URIs, web origins and post-logout redirects of
LibreChat, LiteLLM, LocalAI, papaia-manager and oauth2-proxy are computed from
`DOMAIN_CLIENT` / `DOMAIN_SERVER`, `LITELLM_PUBLIC_URL`, `LOCALAI_PUBLIC_URL`,
`MANAGER_PUBLIC_URL`, and `OAUTH2_PROXY_PUBLIC_URL` (with direct port access
`PAPAIA_HOST:OAUTH2_PROXY_EXT_PORT`) and `NPM_ADMIN_HOST` (exact `/oauth2/callback`): `<URL>/*`, never `*` or `+`. Any other client keeps only entries with
a fully named host and a wildcard at most as the last character of the path. On a node
without LibreChat's own `.env` (Keycloak's node in a distributed installation) the address
of LibreChat is `LIBRECHAT_PUBLIC_URL` of the root `.env`, which the render writes into
every node's bundle; without it the client keeps its addresses and the sync says so. A client
policy `papaia-hardening` enforces PKCE and rejects the password grant and the implicit
flow at every client with `papaia.managed=true`; Keycloak then refuses an update of such a
client that does not name its switches and its PKCE method (send the whole client). A
public client never carries `standard.token.exchange.enabled`.

Redirect URIs and web origins start with `https://` only when the configured hosts do. The
`standard` profile accepts a plain-`http` host (the local defaults such as
`http://host.docker.internal`) and names it in a note of the render and of the realm
sync; `sslRequired external` still makes Keycloak refuse plain http from a non-private
address. A production installation in the `standard` profile therefore needs `https`
hosts for every entry to start with `https://`; the `kritis` profile refuses a plain-`http`
host.

Accounts: the realm ships no test account. Its only account, `admin`, has the generated
`KC_REALM_ADMIN_PASSWORD` as a temporary password. On an existing installation
`papaia-ctl realm sync` looks for the accounts earlier realm templates created
(`admin` / `admin`, `testuser` / `testuser`: the template's user name and e-mail address,
the password never changed since the account was created, no password change pending).
`admin` gets `KC_REALM_ADMIN_PASSWORD` as a temporary password (disabled instead while that
variable is not set); `testuser` is disabled. `--check` reports such an account. An
account whose password was changed is left alone.

### Languages of the sign-in pages

The pages of the bundled Keycloak (sign-in, password, consent, account) follow the language of
the browser: German and English, and English for any other language. They show a menu to change
it. `papaia-ctl realm sync` sets this (`internationalizationEnabled`, `supportedLocales` `de` and
`en`, `defaultLocale` `en`) only in a realm in which none of the three is set. What you set in the
admin console under "Realm settings", "Localization" stays: other languages, another default, and
the switch turned off again, because Keycloak keeps the list of languages then.

What else can change with it: e-mails Keycloak sends to a person may come in German, too. A
language a person chooses may be stored at her account (attribute `locale`). It can then stand as
`locale` in her tokens, and a module that reads it changes its language.

With an external identity provider (`AUTH_PROVIDER=external_oidc`) the core changes nothing
there. Set it in that provider; in a Keycloak: "Realm settings", "Localization",
"Internationalization" on, supported locales German and English, and your default.

### User events of the realm

With the `lifecycle` profile, `papaia-ctl realm sync` sets the realm to store the user events
`UPDATE_PASSWORD`, `REMOVE_CREDENTIAL`, `LOGOUT` and `LOGIN`, next to the service-account
sign-ins `CLIENT_LOGIN` it stores in any case. `LOGIN` is stored for every person's sign-in, with account,
client, IP address and session. papaia-lifecycle needs it to alert on a sign-in of the
emergency account ([permission-report.md](permission-report.md),
[lifecycle.md](lifecycle.md#what-it-does)). Keycloak keeps all user events of a realm for
one period, `eventsExpiration`: 180 days (`EVENTS_EXPIRATION`, two rotation intervals of
a service account) unless the operator set a retention, which is kept. A shorter
retention also shortens the record of service-account sign-ins. Name the stored sign-ins
and their retention in the records of processing.

## Delegation lifetime

A delegation is the offline session a person grants Flow (`flow-engine`) or the assistant
(`assist-gate`) to act on their behalf. How long it lives is one setting of the
installation, the same for both holders because Keycloak keeps it per realm:

| Setting | Meaning | `standard` | `kritis` |
|---|---|---|---|
| `delegations.idle_days` | days without use after which a delegation ends (Offline Session Idle) | default 90, 1 to 365 | default 7, at most 7 |
| `delegations.max_days` | days after the grant after which a delegation ends, however often it is used (Offline Session Max, always on) | default 180, 1 to 365 | default 30, at most 30 |

Only an account with the realm role `offline_access` can grant one. Every account has it
through `default-roles-papaia`, except the `admin` of a realm imported before 1.16.0
([Keycloak README](../src/infra/keycloak/README.md#default-mode--internal-keycloak), "Realm
account", has the step that adds it).

`idle_days` is never greater than `max_days`. With an external identity provider
(federation) 7 / 30 days are recommended in profile `standard` as well.

```sh
papaia-ctl delegations lifetime                      # show the values in effect
papaia-ctl delegations lifetime --json               # the same as JSON (permission report)
papaia-ctl delegations lifetime --idle-days=30 --max-days=90
```

A change is kept in `$PAPAIA_CONFIG_DIR/settings/delegations.json` (mode 0600, part of the
backup of the configuration directory); without that file the defaults of the profile
apply. Then the command renders the platform catalog, which publishes the values as
`delegations {idle_days, max_days}` (holders and the personal area compute expiry dates
from them), and runs `papaia-ctl realm sync`, which writes them into the realm. When the
stack is not running, the value is saved and applied by the next `papaia-ctl start`.
A value left out keeps the one in effect.

- Values outside the bounds are refused and nothing changes (exit status 2); in profile
  `kritis` every value above 7 / 30 days is refused.
- A stored value above the bound of the profile (for example one set before the profile
  was changed to `kritis`) is never used: render, realm sync and catalog stop with a
  message until a value within the bound is set. The command shows such values with
  `"within_bound": false` and exit status 1, and takes new values within the bound (give
  both, as a value left out keeps the stored one); the audit row names the stored values
  as the old ones.
- A settings file that is not the documented document (not JSON, unknown fields, values
  outside 1 to 365 days) is neither shown nor replaced (exit status 1); restore it from the
  backup of the configuration directory.
- Every change writes one audit row `delegation_lifetime_changed` with the values before
  and after, the host account and the time; a refused change writes one with
  `result: denied`, `error_code: PK-INPUT-001` and no values. The row is written before
  the file; when the file cannot be written, a second row with the same correlation id
  follows (`result: error`, `error_code: io`) and the values in effect stay as they were.
- A shorter value applies to existing delegations at their next renewal; a delegation
  that is older than the new maximum age ends then and is granted anew.

The command runs on a single-node installation; it is not available in a distributed one
yet. The variables `KC_OFFLINE_SESSION_IDLE_DAYS` and `KC_OFFLINE_SESSION_MAX_DAYS` of
1.10.0 pre-releases are no longer read; the realm sync names them in a note when they are
still set.

## Where values come from

`tools/papaia-ctl setup` derives or generates most variables; few are genuinely
operator-supplied.

| Origin | Examples |
|---|---|
| Operator-supplied (flag or interactive prompt) | `PAPAIA_HOST`, `AUTH_HOST`, `--env`, `--host-ip`, `--backup-dir` |
| Derived from the above | `OIDC_ISSUER`, `OIDC_AUTH_URL`/`OIDC_TOKEN_URL`/`OIDC_JWKS_URL`, `OPENID_ISSUER`, `GENERIC_*_ENDPOINT`, `DOMAIN_SERVER`/`DOMAIN_CLIENT`, `*_PUBLIC_URL`, `OAUTH2_PROXY_COOKIE_SECURE`, `COMPOSE_PROJECT_NAME`, `PAPAIA_PROJECT`, `DOCKER_NETWORK`, `PAPAIA_BACKUP_DIR` |
| Generated (see [Secrets handling](#secrets-handling)) | every key shipped with a `GENERATE_…` placeholder |
| Static defaults | `*_EXT_PORT` variables, `TRUST_PROXY` |

A later `setup` or `upgrade` without `--auth-host` keeps the stored `AUTH_HOST`, and with
it the token issuer. The exception is a value that only matches what setup derived from the
previous `PAPAIA_HOST`: it follows a changed `--app-host` (or a new answer to the prompt).
For a local host the match ignores the scheme, since older releases derived those as
`http`; a domain name must match with its scheme. A value stored while an external OIDC
provider was in use is not kept either: switching back to the bundled Keycloak derives it
again. The interactive prompt pre-fills by the same rules. Behind the bundled proxy a value
that is the port address an earlier release derived (`https://<host>:8110`) moves to the
edge name, since that port is no longer published. With direct port access, after changing
`KEYCLOAK_EXT_PORT` on a local host, pass `--auth-host` with the new port.

When a plain-http browser URL (`PAPAIA_HOST`, `MANAGER_PUBLIC_URL`,
`LITELLM_PUBLIC_URL`, `LOCALAI_PUBLIC_URL`, `QDRANT_PUBLIC_URL`, `NPM_ADMIN_HOST` or
LibreChat's `DOMAIN_SERVER`) is on the `AUTH_HOST` hostname or a subdomain of it — with
direct ports on `http://host.docker.internal`: LocalAI there, Keycloak on
`https://host.docker.internal:8110`; the interfaces that only browsers reach are on
`http://localhost` there — the papaia realm sets Keycloak's
`Strict-Transport-Security` header to `max-age=0`. HSTS applies to a hostname on every
port, and Keycloak's default (one year, `includeSubDomains`) would make the browser
upgrade those http URLs to https. `papaia-ctl start` applies the value to an existing
realm too, as long as the realm still has Keycloak's default header, and restores the
default once the hostnames no longer overlap. A deployment whose plain-http services
live on hostnames of their own keeps Keycloak's default HSTS.

This covers responses of the papaia realm only. Keycloak sends its default header on
responses outside a realm — the static files under `/resources/` that every login page
loads, `/`, and the admin console of the `master` realm — and that cannot be configured.
Each Keycloak page visit therefore pins the hostname again; the next papaia-realm
response clears it, in practice the redirect back to the app after a completed login.
After an aborted login or a visit to the admin console, the browser upgrades the
http services on that hostname until then. To clear it, complete a login (LibreChat
is on `http://localhost:8000` by default and is not affected), or remove the entry in
the browser (Chrome: `chrome://net-internals/#hsts`, *Delete domain security
policies*). Serving the plain-http services on a hostname of their own avoids the
problem completely, e.g. `--manager-host=http://localhost:8120
--litellm-host=http://localhost:8200`; `papaia-ctl realm sync` gives an existing realm
the redirect URIs of the new hosts on the next `start`.

See `tools/lib/resolve.py` for the exact derivation logic, or run
`tools/papaia-ctl setup --help` for the flag reference.

## New variables in a newer release

A release can add variables to a `.env.example`. The canonical `.env` files under
`$PAPAIA_CONFIG_DIR` pick them up without operator action:

- `papaia-ctl start` appends every variable the checkout's `.env.example` ships and the
  bundle `.env` lacks, before the bundle is copied into the checkout. This covers a
  checkout moved by `git pull` or a branch switch, not only by `upgrade`.
- `papaia-ctl setup` and `papaia-ctl upgrade` (which runs `setup`) add them as well, in
  the position the template gives them.

Only missing variables are added. An existing value is never changed, and `start` appends
to the file instead of rewriting it, so hand-written values and comments survive. New
keys are listed on the console (`Added 3 new variable(s) to ai/librechat/.env: …`); a
second start adds nothing. A new `GENERATE_…` secret receives a generated value, and a
new alias of a shared secret takes the canonical value. Nothing is added to
`infra/keycloak/.env` with `AUTH_PROVIDER=external_oidc`, and a key that `setup` still has
to migrate from a renamed one is left to `setup`.

A *changed default* of a variable that already exists is not applied: the value in the
bundle is yours. Change it in `$PAPAIA_CONFIG_DIR` by hand when a release note asks for it.

## Secrets handling

`tools/papaia-ctl setup` generates secrets with a sticky-by-default algorithm (also
documented in `tools/lib/secrets.py`'s module docstring):

1. **Which keys are secrets** — those whose *shipped* `.env.example` value uses the
   `GENERATE_…` marker. The marker, rather than a name heuristic, is the source of
   truth: it leaves literals like `KC_DB_PASSWORD=keycloak` and empty third-party API
   keys untouched, and never misses an unconventionally named secret such as
   LibreChat's `CREDS_IV`.
2. **Stickiness** — a value is only (re)generated while it is still a placeholder or
   empty. A customized value is never touched. `--force` regenerates everything
   unconditionally, which invalidates active sessions and externally shared API keys.
3. **Generation method** — 24 raw bytes hex-encoded for most secrets (the shape of
   `openssl rand -hex 24`); exactly 32 raw bytes base64-encoded for `*_COOKIE_SECRET`
   (oauth2-proxy's documented requirement); exact 32/16-byte hex for LibreChat's
   `CREDS_KEY`/`CREDS_IV` AES-256-CBC pair, which must be precisely those lengths or
   LibreChat refuses to start.
4. **Cross-file aliases** — some secrets must hold the *same* value in more than one
   service's `.env` (a Keycloak client secret and the matching
   `OPENID_CLIENT_SECRET` / `GENERIC_CLIENT_SECRET` in the consuming service).
   `secrets.py`'s `SECRET_ALIASES` table generates the canonical value once and fans it
   out to every alias, overwriting a drifted copy even when it is not a placeholder — a
   stale copy here silently breaks OIDC token exchanges.

Only core clients are covered. Addon clients (`paperless`, …) register their own OIDC
client and generate their own secret during addon installation; the core neither stores
nor generates those values.

Secrets live only in gitignored `.env` files — the per-service `src/**/.env` files
Compose reads, and the canonical copy under `$PAPAIA_CONFIG_DIR` that `papaia-ctl` reads
back on every re-run. Neither is ever committed. The generated Keycloak realm import
(`$PAPAIA_CONFIG_DIR/infra/keycloak/realm-import/papaia-realm.json`) has every
`${env.…}` placeholder substituted with its real value before Keycloak imports it; this
supersedes Keycloak's own import-time substitution, which was found unreliable.

The audit store is the exception: its database passwords, its signing key and the key of
its pseudonyms are files under `$PAPAIA_CONFIG_DIR/infra/audit/secrets/`, handed to the
containers as Docker secrets, never `.env` variables. `papaia-ctl start` creates missing ones and keeps existing
ones ([audit.md](audit.md)).

## Migrating an existing installation

`papaia-ctl setup` renames, relocates and drops env keys that changed shape between
releases (`resolve.migrate_env_keys`). It runs unconditionally and is a no-op once a
bundle is current, so upgrading needs no manual edit — re-run `setup` against the
existing `--config-dir` and the values carry over.

Renamed:

| Previously | Now |
|---|---|
| `OIDC_ISSUER_KC_AUTH` | `OIDC_AUTH_URL` |
| `OIDC_ISSUER_KC_TOKEN` | `OIDC_TOKEN_URL` |
| `OIDC_ISSUER_KC_CERTS` | `OIDC_JWKS_URL` |

Relocated from the root `.env` to `src/ai/librechat/.env`:
`LIBRECHAT_AGENTS_DIR`, `LIBRECHAT_PROMPTS_DIR`.

Removed — nothing read them: `TIMEZONE`, `OIDC_CLIENT_ID`, `OIDC_ROLE_CLAIM`,
`OIDC_USERNAME_CLAIM`, `OIDC_EMAIL_CLAIM`, `LITELLM_EXT_PG_PORT`,
`LITELLM_EXT_PROMETHEUS_PORT`, `JINAAI_EXT_PORT`, and the addon client secrets
`KC_PAPERLESS_CLIENT_SECRET` and `KC_QDRANT_RAG_CLIENT_SECRET`.

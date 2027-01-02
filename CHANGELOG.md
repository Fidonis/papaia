# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release notes are generated automatically by [release-drafter](https://github.com/release-drafter/release-drafter)
based on merged pull requests; this file mirrors the published releases.

## [Unreleased]

<!-- Updated automatically by release-drafter as PRs are merged to `main`. -->

### Upgrade notes

- **The upgrade from 1.16 can move the model gateway from LiteLLM to agentgateway, also without a
  terminal,** for example when it is started from the management panel. It does so when LiteLLM
  holds nothing agentgateway would leave behind (see "Changed"). To stay on LiteLLM on one host,
  run `papaia-ctl setup --model-gateway=litellm` before the upgrade. On a distributed
  installation, run the upgrade on a terminal and answer no.
- **Chat routes rated `special` or `professional_secret` gather nothing for the company or a team
  any more** (#1023). A request of the chat names no data class and counts as the class of its
  route. A person's own memory learns as before; `docs/memory.md` says what it takes to gather
  from the chat there.
- **An upgrade from 1.16 does not ask about the pairings of the new suite.** Its closing report
  lists the open ones and names the command that confirms them.
- **An upgrade from 1.16.1 or earlier checks the new images of an add-on only in the add-on's
  stage.** Where that stage refuses an image the bill of materials does not list and you trust it,
  continue with `papaia-ctl upgrade --resume --accept-unlisted-images=<add-on>`.

### Added

- **Exact egress hosts set by the operator** (add-on contract generation 33). An add-on that
  declares a frame under `networks.egress.operator_hosts` (`*.example.org`) gets the exact hosts
  the operator lists for it in `security/egress-operator-hosts.yaml`, on port 443, for hosts
  that depend on the installation such as a tenant name. An add-on without a frame gets none and
  a host outside the frame stops the render; a protected host is left off the list with a warning
  (`docs/egress.md`, "Operator hosts", ADR 0054).
- **The connection registry as a source of the egress proxy** (profile `connect`, ADR 0055):
  the source `papaia-connect` has an empty allow list, and exactly `login.microsoftonline.com:443`
  while the switch `CONNECT_M365_PERSONS=direct` (read only by `papaia-ctl`) is set in
  `infra/connect/.env`. The registry and the proxy
  share the internal network `<project>-papaia-connect-egress`. The registry's own network stays
  routed until a release of the registry reads its signing keys at an internal address
  (ADR 0055); the pinned image does not, so the registry connects as before. The next
  start recreates the registry and the proxy to join the new network, and a
  `PAPAIA_SUBNET_POOL` takes one more block (`docs/egress.md`, "The connection registry").
- **A declared inference host works with the model gateway on another node** (#1093, ADR 0059):
  while such a host is a route, the gateway's node runs a `papaia-egress` of its own that holds the
  gateway's hosts, the protected hosts and the corporate proxy, and nothing of another source.
  `topology firewall` lists the connection from that node and `doctor` asks the host from there.
  Until now the render refused the route in the presets `dmz-split` and `dmz-edge`
  (`docs/distributed.md`, "A declared inference host").
- **Prices per model** (#1108). An entry of `overlay/ai/model-gateway/models.yaml` takes
  `price: {input, output}` per one million tokens. Both gateways record the cost of each request
  with it, and costs set in the overlay of LiteLLM's configuration are carried over to
  agentgateway. A model without a price is told apart from a price of 0.
  `papaia-ctl settings set models.currency EUR` labels the amounts (default USD; no conversion).
- **Checked model changes for papaia-manager** (#1107, #1108, ADR 0056). The core checks and
  writes them with `model-config-show`, `-check`, `-apply`, `-approve`, `-reject` and `-revert`:
  they change `models.yaml`, the default models and a provider key after the checks of the render,
  with an audit row per object. While `approvals.four_eyes` is on, another person approves a
  change. A stored key is used only for the server it serves already, and a server address that
  points into the installation is refused unless it is one of the stack's model servers. The new
  realm role `agentgateway-editor` says who may change models on the page Models of
  papaia-manager, which needs papaia-manager 1.15.0. It is part of no composite role,
  `papaia-admin` included. With the bundled Keycloak the next `start` adds it to a running realm;
  with an external identity provider, create the role there by hand. agentgateway's read-only UI
  says where models are changed and with which role.
- **`PAPAIA_DEFAULT_STRUCTURED_MODEL`** names a model of its own for `papaia-structured`; without
  it the alias follows `PAPAIA_DEFAULT_MODEL` as before.
- **`papaia-ctl model-gateway migrate-report --write`** puts the models (with their prices) and
  keys that can be taken over into `models.yaml` and `keys.yaml`; `--declare-servers` also
  declares servers outside the installation. The report names teams and routes too. A model taken
  over is named in `PAPAIA_MODEL_DATABASE_ROUTES` until it is deleted in LiteLLM (#1088).
- **`upgrade` asks about the pairings a new suite brings** (#1122). It shows the pairings of the
  target that nobody has decided on, read and write marked, and asks once (default: no); a yes is
  written before the target starts, so no further `start` is needed. `--approve-pairings=<sha256>`
  does the same without a terminal, also with `--resume`, and the sha256 of another list is refused
  before anything changes. `-y` never confirms: the closing report then names what stays open with
  the command. `--dry-run` lists the pairings, and `doctor pairings` warns while pairings of the
  installed suite are not recorded. The question comes with upgrades started from 1.17.0.
- **A distributed installation restores encrypted restore points** (#1091).
  `papaia-ctl restore --identity=FILE|-` opens the point on the controller and sends each node its
  data through the connection, without a decrypted copy of an archive on a node or the controller,
  also after an abort. A missing or wrong key ends the run before the first change
  (`docs/distributed.md`).
- **The memory database has a schema version and forward-only migrations** (#1022). The schema job
  applies what a database lacks in one transaction. `papaia-memory` refuses to start on a database
  newer than its image, and `person export` and `person erase` of it refuse too; the way back is
  the restore point from before the upgrade.
- **The manager's pages are in the platform catalog** (#1074), so that modules can link to its
  pages for modules, user accounts (bundled Keycloak only) and the audit log, while the profile
  `manager` is on and has an https address. The module switcher shows the manager to
  `manager-admin`, `papaia-admin`, `papaia-auditor`, `papaia-confirm` and `memory-editor` only.
- **`addon forget` removes the service of a module from papaia-connect** (#1095). For a module
  with service accounts, the registry removes what it holds for the service (the accounts of its
  service accounts, bindings and mandates) after a dry run and the confirmation.
- **`addon check` refuses a personal area that shares its audience with tools for services**
  (#1092, ADR 0045). Install, start, upgrade and rollback refuse it too, with the text of the realm
  sync, before anything is written. With an external identity provider it is only a warning.
- **A tool server can read the signed-in person's preferences** (#718, ADR 0046, add-on contract
  generation 34). The naming register marks the resource clients `mcp-paperless` and `mcp-espocrm`
  as preferences readers. With the approved pairing of such a client with `papaia-prefs` (effect
  `r`), the profile `me` on, the server installed and the add-on's public key declared in
  `client_keys`, the realm sync lets the client exchange a token it received for one that reads the
  person's preferences. Without these the client stays bearer-only, and an installation without
  such a pairing is not changed. An add-on that declares the key of one of these clients lists
  `requires.addon_api: [34]`. To use it, with an add-on version that declares its key, run
  `papaia-ctl pairing approve --client=mcp-paperless --audience=papaia-prefs --effects=r` (or for
  `mcp-espocrm`), then `papaia-ctl start`.

### Changed

- **The upgrade from 1.16 moves an installation from LiteLLM to agentgateway** (#1088, ADR 0057)
  when LiteLLM holds nothing agentgateway would leave behind: on a terminal after one question
  (default yes), without a terminal right away. What would stay behind is named, such as models in
  LiteLLM's database, keys, budgets, rate limits, teams and routes, and only a yes moves then.
  A LiteLLM named on purpose and a reverse proxy of your own without the confirmation that no
  forward to the gateway is left also keep LiteLLM unless the answer is yes, and a LiteLLM that
  does not answer stays. An installation that comes from before 1.16 keeps the answer it gave to
  the question of 1.16.0. agentgateway has no budgets, shows no usage history of LiteLLM's,
  generates no images and serves no Ollama API. On one host LiteLLM keeps running beside
  agentgateway until `papaia-ctl setup --enable-litellm=false`; on a distributed installation it
  stops with the move and its own address goes away. `papaia-ctl setup --model-gateway=litellm`,
  then `start`, switches back.
- **A model address in `models.yaml` with a `?` or `#` and nothing after it is refused too**
  (#1108), like one with a query or a fragment: the render stops and names the model. Take such a
  sign out before the upgrade.
- **LiteLLM 1.116.0 (was 1.115.1)** and **Firecrawl 2.11.995 (was 2.11.991).** LiteLLM 1.116.0
  takes the total a provider names in its answer as the cost of a request. While a model has an
  input or output price, the render sets
  `litellm_settings.custom_pricing_overrides_provider_returned_cost`, so that price keeps
  counting.
- **Nothing is gathered for the company or a team from conversations of the class `special` or
  `professional_secret`** (#1023). A request that names no class, as of the chat, counts as the
  class of its route. A person's own memory learns as before.
- **Learning for a person's memory follows the gateway's checks and the class a request names**
  (#1149, #1165, `docs/memory.md`).
- **Earlier answers are left out in two more cases** (#1025). While a person has their memory
  switched off, the gateway takes out of earlier answers what they repeat from that person's
  entries. While `papaia-memory` does not answer, the model asked in a request of a person gets a
  note in place of each earlier answer if it is not rated, or if it is rated below `confidential`
  and another conversation model is rated higher. The chat keeps the conversation, and after the
  outage the answers go to the model again.
- **A statement that only adds a clause to a waiting one** is put to the model once more, alone, so
  that the two can be counted together (#1027).
- **A `client_keys` file that cannot be used counts as no key for its client** (#1170).
  `realm sync` and `realm keys apply` name the client and the reason, remove the keys registered
  for that client and apply the other files. `realm sync --check` reports a fail, and
  `realm keys apply` exits 1 while a file of the named module cannot be used.
- **`doctor model_endpoints` asks the declared hosts while LiteLLM is off** (#1093): it asks from
  `papaia-egress` as agentgateway's source, on a single host too. Until now it skipped them, so a
  host that does not answer now shows as a failed check.

### Fixed

- **A request to forget looks a second time** (#1024) for the same matter, over all entries and
  open suggestions of the person. An open suggestion it finds is dropped; for an entry, Mein
  Bereich asks whether to drop it, and that question ends when the entry does.
- **A restore no longer brings an erased person's own documents back into the search server**
  (#1090, ADR 0058). `person erase` enters what it removes there in the erasure journal
  `knowledge-base`, and `start` applies it again after `restore`, `rollback` and
  `recover-snapshot`, before `qdrant-mcp` serves; `person verify-erasures` asks the search server
  too. `restore --no-restart` stops the search server and `qdrant` before it writes their volume.
  This closes the gap 1.16.0 named ("The erasure has no journal entry yet"). The journal is kept
  with the profiles `rag` and `lifecycle` on one host and with `PAPAIA_BACKUP_DIR` set. An erasure
  run before 1.17.0, or with the search server's tool `erase_personal_data`, is in no journal:
  after restoring a restore point from before it, run `person erase` for that person again
  (`docs/lifecycle.md`).
- **The declaration of the workplace names its projects** (#1153): `person erase` expects the
  category `projects` in the receipt from a workplace 0.7.0 pin on, and the record of processing
  lists it, as it does the files that conversations produce.

## [1.16.2] - 2027-01-02

Release of suite 1.16.2: corrections of the core 1.16.1. The suite matrix is unchanged.
papaia-manager 1.14.1, papaia-me, papaia-work (papaia-work-bff and papaia-work-web),
papaia-studio, papaia-flow and papaia-assist keep their versions, and papaia-data stays outside
the suite.

### What operators will notice

- **An erasure ends `partial` while papaia Flow, Studio, Assist or Data is installed.** `papaia-ctl
  person erase` names the add-on it did not ask and keeps the account until a version of the add-on
  declares its data. [docs/person-requests.md](docs/person-requests.md#output-of-a-run) says what
  to do until then. Requests that ended `done` before may lack these add-ons; check them (#1135).
- **`restore` ends with exit code 3 while the erasure check holds the platform closed.** The data
  is restored then. With the profile `lifecycle` the command can take up to about 7 minutes longer.
  Adapt a script that takes every code but 0 for a failed restore (#1138).
- **`addon install` no longer reports a complete installation while values are open.** It names them
  and still exits 0 (#1133).
- **The first `addon start` can end with exit code 2 on Linux when the operator is not root.** The
  command names the files that root has to hand over and the `sudo … pki renew` to run; `addon
  start` works after it. Before, the containers started and restarted without end (#1172).
- **Existing add-ons keep their Compose project and their volumes.** Two installations on one host
  that already share an add-on do not separate by themselves (#1132).
- **The corrections of `upgrade` take effect with the next upgrade.** Stage 0 runs the code of the
  installed release, so an upgrade from 1.16.1 or earlier still has the faults of #1113 and #1114.

### Release

- `VERSION` is `1.16.2`. The own images papaia-audit, papaia-chat-relay, papaia-docker-gate,
  papaia-egress, papaia-extract, papaia-lifecycle, papaia-memory, papaia-people, papaia-replay
  and papaia-websearch are built again with this version from unchanged sources and pinned as
  `<name>:1.16.2@sha256:<digest>`.
- The signed bill of materials `compat/suite-1.16.2.yaml` lists every image of the delivery.
- Core 1.16.2 belongs to the row of suite 1.16.0 and accepts the same manager, module and add-on
  versions; `compat/suite-kit.yaml` keeps describing suite 1.16.0.
- `tools/check-image-pins check --mode=release` checks that every pin resolves.

### Fixed

- **The chat keeps the tool calls of a streamed answer that starts without a role.** With
  agentgateway and a LocalAI chat model, a tool was shown as run with empty arguments, and its
  server got no request, whenever the model wrote something before the call. An override made for
  the workaround of #1115 can go after the upgrade (#1115).
- **Sign-in to the workplace works with a public certificate on the auth host.** When the address
  of the identity provider is public, `certs/edge-trust.crt` also holds the root certificates this
  host trusts, so a certificate of a public CA or of a CA the host trusts is accepted. A local
  address and a certificate bundle of the operator change nothing. The override
  `WORK_OIDC_CA_FILE: ""` is no longer needed (#1146).
- **`setup` and `start` under `umask 077` leave the mounted folders readable.** `certs/`,
  `certs/trust/` and `knowledge-map/` get read and search for everyone whatever the umask, and an
  installation that is stuck is repaired by the next `papaia-ctl start`. The configuration
  directory itself stays private (#1147).
- **`addon start` stops before a container starts when services cannot read their keys**, as `start`
  does, and names the files and the command that hands them over. Only the certificates of that
  add-on count. `addon upgrade` and `addon rollback` still only warn (#1172).
- **The hint about the missing embedding model names the right file**,
  `overlay/ai/model-gateway/models.yaml` (#1148).
- **Stage 0 of `upgrade` checks the images of the add-on version `--addon-path` moves to.**
  `--accept-unlisted-images=NAME` accepts those of the running and of the new version, and a
  refusal comes before anything is changed, with `--dry-run` too. `upgrade --resume` takes the
  option for a stage that is still due (#1113).
- **`upgrade` no longer hangs while it fetches the release tags.** The fetch asks no question, ends
  after 60 seconds at most and names the reason before the run goes on with the tags of the checkout
  (#1114).
- **Restore and rollback count erasure journal entries from the start of the restore point**
  (#1171).
- **`addon uninstall --purge-data` deletes folders a container wrote as root** (#1129), such as the
  `keys` folder of an add-on with `client_keys`, through a short-lived container. It ended with a
  traceback, the volumes deleted and the add-on still registered. When the container cannot do it,
  the command says so before anything is removed and names the `chown` that hands the folder over.
  `addon forget`, which failed on such a folder after dropping the confirmed names of the add-on,
  does the same; when a deletion fails, the name stays held and the command can be run again.
- **`addon rollback --restore-data` takes `--identity=FILE|-`** (#1130), the key of a backup
  recipient, and checks it before the add-on goes back a version. It asked for the option and
  refused it as unknown.
- **`addon install` checks the answers at a terminal** (#1133): one that is empty or does not fit the
  `type` or `pattern` of its prompt is asked again with the hint. A prompt with `optional: true` may
  stay empty, Enter takes a default as before, and Ctrl-D leaves a value open. With values still
  open, also without a terminal, the command names them at the end instead of reporting a complete
  installation; it still exits 0, and `addon start` refuses until they are set.
- **The bundled proxy starts again after a switch from the security profile `kritis` back to
  `standard`.** Its stored hosts still named the client certificate that only `kritis` mounted, so
  nginx did not start, `papaia-ctl start` gave up, and the step that rewrites the hosts never
  ran. `start` now mounts the certificates into the proxy once more while a stored host names
  them, and recreates the proxy without them as soon as `npm-provision` has rewritten the hosts.
  An installation that is stuck comes up with the next `papaia-ctl start`. A host made by hand
  that names the certificates is not altered and keeps them mounted (#1136).
- **Two installations on one host no longer share the containers and volumes of an add-on.**
  `addon install` recorded the add-on's name as its Compose project in every environment, so
  `addon start` in a second installation stopped the add-on of the first. In a named environment
  (`setup --env=dev`) a new add-on now gets the project `papaia-dev-<name>`. An add-on that is
  installed, or was uninstalled with its data kept, keeps its project, because its volumes carry
  the name. When containers of the project, running or stopped, were started by another
  installation, `addon start`, `stop`, `upgrade`, `rollback`, `uninstall` and a first `install`,
  `restore` and `rollback` are refused before they change anything, and `start` and `stop` of the
  stack leave the add-on out. A restore is also refused when the point holds the add-on under
  another project than the one recorded now and a volume it would write exists. A first `install`
  is also refused when the project has volumes already and the configuration has no settings of
  the add-on; that includes an install after `addon uninstall` and `addon forget` while the
  volumes exist. Two installations that share a project already do not separate by themselves: the
  message names the entry in `deployment.yaml` to change, and the add-on then starts with empty
  volumes. Not protected are shared volumes without a container of the other installation, a
  `backup`, which archives the volumes of a shared project, and a distributed installation, which
  makes none of these checks (#1132).
- **A request for information or erasure names every add-on it did not ask.** `papaia-ctl person
  export` and `person erase` left out an add-on whose manifest declares no stored personal data,
  said nothing and ended `done`. Each such add-on is now listed as `not included` with the reason,
  in the output and in `index.json`. When its manifest declares a person action or data in the
  personal area all the same, the request ends `partial`, an erasure keeps the account, and the
  audit log gets a row `not_asked`. This concerns papaia Flow, papaia Studio, papaia Assist and
  papaia Data until a version of them declares its data: answer for them separately. Requests that
  ended `done` before may lack them; check those. `addon install` warns about such a manifest
  ([docs/person-requests.md](docs/person-requests.md#output-of-a-run),
  [#1135](https://github.com/Fidonis/papaia/issues/1135)).
- **`doctor` says which add-ons its audit checks cannot judge.** `doctor audit_outbox` passed with
  "0 rows waiting" while an add-on held undelivered rows in its own database. The line now speaks of
  the outboxes of the core and names the active add-ons it cannot see, and `doctor siem` warns
  about a running add-on that has had an audit certificate for more than two hours and never had
  an event stored. A backlog in an add-on that has delivered before is still not visible to the core
  ([#1137](https://github.com/Fidonis/papaia/issues/1137)).
- **A restore no longer leaves the platform closed for accounts the start gate erased again.** The
  erasure check after a restore did not wait for the replay when papaia-lifecycle gave no status yet
  or its first attempt failed. It waits now, at most 300 s, and looks again for two minutes after a
  finding; it lifts the hold only after a check that found nothing. While the platform is held,
  `restore` and `addon rollback --restore-data` end with a warning and exit code 3 instead of
  success, and name `papaia-ctl person verify-erasures` as the first step. When
  the hold cannot be set because papaia-lifecycle does not run, gives no answer or is too old, the
  check tries again, says that the platform could not be held closed and names what to do; the
  next clean run also removes a hold whose answer was lost
  ([#1138](https://github.com/Fidonis/papaia/issues/1138)).
- **The client `flow-cli` may ask for the scope `aud-flow`.** The realm sync created the public
  client of Flow's command line without it, so a sign-in with the device flow that asked for the
  audience `flow` got a token without `aud`. It assigns the scope while Flow is installed, as for
  `flow-console`, and nothing else. This is the part of the core only: the command `flow` also has
  to sign in with this client, which is up to papaia Flow (#1134).
- **A pairing with `--roles` that takes the audience from a service account is named.** The
  identity provider leaves a scope that maps roles out of the token of an account that holds none
  of them, so a declared service account of the same audience gets no `aud` and the server
  answers `401`. `papaia-ctl pairing approve` still approves and `papaia-ctl realm sync` still
  runs, but both warn now, name the account and say how to give it the audience back: revoke the
  pairing and sync. Tokens, scopes and roles are unchanged (#1131).

## [1.16.1] - 2026-12-30

Release of suite 1.16.1: corrections of the core 1.16.0, with papaia-manager 1.14.1. The suite
matrix is unchanged. papaia-me, papaia-work (papaia-work-bff and papaia-work-web), papaia-studio
and papaia-assist keep their versions, papaia-flow is 0.3.1, and papaia-data stays outside the
suite.

### Release

- `VERSION` is `1.16.1`. The own images papaia-audit, papaia-chat-relay, papaia-docker-gate,
  papaia-egress, papaia-extract, papaia-lifecycle, papaia-memory, papaia-people, papaia-replay
  and papaia-websearch are built reproducibly with `tools/build-images build` and pinned as
  `<name>:1.16.1@sha256:<digest>`.
- The signed bill of materials `compat/suite-1.16.1.yaml` lists every image of the delivery and
  the pairing `papaia-manager` -> `papaia-connect`.
- Core 1.16.1 belongs to the row of suite 1.16.0 and accepts the same manager, module and add-on
  versions; `compat/suite-kit.yaml` keeps describing suite 1.16.0.
- `tools/check-image-pins check --mode=release` checks that every pin resolves.

### Changed

- **Firecrawl 2.11.991 (was 2.11.989)**, and its MCP server is the build of 29 December 2026 (was
  that of 28 December).

### Fixed

- **A source whose rows are missing in the audit store is named and can be continued on the
  record.** papaia-audit refuses such a source for a gap (`audit.source_seq_gap`), for example after the
  restore of a backup of 1.15.0 or earlier. It records that refusal now, `papaia-ctl doctor siem`
  fails and names the source, the last stored and the refused number and how many rows are
  missing, and `papaia-ctl audit continue` takes the source with the new switch `--accept-gap`.
  Without the switch the command names the missing range and changes nothing. The missing range,
  the reason and the host account are kept in `audit.numbering`, and the `config_changed` event
  (`audit_source.accept_gap`) names the range; nothing is filled in
  ([docs/audit.md](docs/audit.md#a-source-with-missing-rows---accept-gap)). The event of every
  `audit continue` now names the host account (Fidonis/papaia#1069).
- **agentgateway uses a module key as soon as it is made, also with the configuration on a
  Windows drive.** The gateway waits for an event of the file system to load its changed
  configuration, and none reaches a container there: after the first `start` the workplace and
  the RAG system got `401` for every model until the gateway was restarted, and so did every
  add-on installed later. Every command that writes the configuration now asks the
  running gateway whether it uses that version and restarts it if not, and
  `papaia-ctl doctor model_gateway` fails while it uses an earlier one. On a
  distributed installation the gateway is not restarted; the check fails on its node (#1098).
- **The manager reaches the connection registry.** While the profiles `manager` and `connect` run
  on the same host, `papaia-manager` gets a client certificate of the platform PKI, joins
  `papaia-connect-net` and gets the paths of the three files. The pairing `papaia-manager` ->
  `papaia-connect` holds exactly the effects `r`, `w` and `d` and takes effect once it is
  confirmed; while `approvals.four_eyes` is `on`, it waits for a second host account. A person
  with the role `connect-admin` can then manage the accounts of services in the manager, which
  needs papaia-manager 1.14.1 ([#1067](https://github.com/Fidonis/papaia/issues/1067)).
- **`rollback` deletes the volumes of the add-ons the restore point does not hold, also after an
  earlier restore.** A restore of 1.15.0 or earlier made volumes without the labels of Docker
  Compose, and Compose spares those: `rollback` named the add-ons as deleted for good and left
  the data. It now names each of these volumes before the confirmation and deletes it by name once
  the checkout has moved. Volumes of other add-ons, of an add-on removed before, of the core and
  of other projects are never touched. A volume that stays is named with the reason, also when
  Docker refuses to delete it. A rollback from 1.16.0 may have left some: look for them with
  `docker volume ls` and remove them by name
  ([#1076](https://github.com/Fidonis/papaia/issues/1076)).
- **`rollback` says when it cannot tell whether the erasure probe will fail.** When the commit of
  the release to go back to is missing in the checkout, it said nothing, as if no journal were
  affected.
- **A web search of the chat without a reranker model no longer logs a refused key.** The chat
  asked the reranker on each search even when no model was named for it, and the model gateway
  answered 401. Without `RERANKER_MODEL` in `ai/jinaai/.env` the rendered `librechat.yaml` now
  sets `webSearch.rerankerType: none`, and the chat takes the passages in the order of the page
  as before. A reranker type of your overlay and another Jina address stay in effect. No step is
  needed beyond the upgrade (`docs/web-search.md`,
  [#1083](https://github.com/Fidonis/papaia/issues/1083)).
- **The chat finds the workflows of papaia Flow.** The access token of the chat did not name the
  person in the claim `person_id`, so Flow's tools connected but `find_workflows` was always
  empty. The client `librechat` now maps the claim like the clients of the other modules. Its
  value is the user id the token already holds as `sub`, so no recipient of the token learns
  anything new. An existing installation gets the mapper with the next `papaia-ctl start`, which
  `upgrade` runs; a person who stays signed in gets the claim with the next access token. With an
  external Keycloak, add the mapper by hand (`src/infra/keycloak/README.md`)
  ([#1075](https://github.com/Fidonis/papaia/issues/1075)).
- **A full distributed restore no longer reports success when the start after it failed.** In a
  distributed installation, `papaia-ctl restore` now says that the data is restored but the
  platform is not in order, names `papaia-ctl start` as the next step and ends with exit code 3.
  `backup.log` records `result=partial` with `start=failed`. The same final message replaces
  "restore failed" where a restore of the chat or model gateway data alone could not set up the
  chat role or the model keys again ([#1057](https://github.com/Fidonis/papaia/issues/1057)).

### Security

- **papaia-manager 1.14.1 contains a Docker Compose plugin without the seven known HIGH findings of
  5.8.1.** They were accepted until 2027-01-12; `security/exceptions.yaml` has no entry any more.
- **papaia-audit, papaia-memory and papaia-websearch take the fixed SQLite library.** Alpine
  replaced `sqlite-libs` 3.54.1-r1 with 3.54.1-r2, which fixes CVE-2026-154739 and
  CVE-2026-154740. With the earlier version gone from the repositories, the three images no
  longer built. Their programs are unchanged.

## [1.16.0] - 2026-12-30

Release of suite 1.16.0: agentgateway is the model gateway of a new installation, the
workplace gets web search, document text, presets and an erasure journal, and the knowledge map
answers through the platform catalog. papaia-manager 1.14.0, papaia-me 0.5.0, the workplace
papaia-work 0.6.0 and the connection registry papaia-connect 0.3.0 are pinned. Studio, Flow and
the assistant (papaia-studio 0.3.0, papaia-flow 0.3.0, papaia-assist 0.2.0) are part of the
suite again; papaia-data stays outside it.

### Release

- `VERSION` is `1.16.0`. The own images papaia-audit, papaia-chat-relay, papaia-docker-gate,
  papaia-egress, papaia-extract, papaia-lifecycle, papaia-memory, papaia-people, papaia-replay
  and papaia-websearch are built reproducibly with `tools/build-images build` and pinned as
  `<name>:1.16.0@sha256:<digest>`.
- The signed bill of materials `compat/suite-1.16.0.yaml` lists every image of the delivery.
- Suite 1.16.0 serves the add-on contract window 1..32. It names papaia-manager
  `>=1.14.0,<1.15.0`, papaia-me `>=0.5.0,<0.6.0`, papaia-work `>=0.6.0,<0.7.0`, papaia-connect
  `>=0.3.0,<0.4.0`, papaia-studio and papaia-flow `>=0.3.0,<0.4.0`, papaia-assist
  `>=0.2.0,<0.3.0`, paperless `>=3.0.0,<4.0.0`, qdrant and qdrant-connect `>=4.0.0,<5.0.0` and
  espocrm `>=0.2.0,<0.3.0`. `compat/suite-kit.yaml` describes the same suite.
- The images papaia-manager 1.14.0, papaia-me 0.5.0, papaia-work-bff and papaia-work-web 0.6.0,
  papaia-connect 0.3.0, papaia-knowledge-map 0.4.0, qdrant-mcp-rbac 0.8.0 and qdrant-ingest 1.5.0
  are pinned by digest.
- `tools/check-image-pins check --mode=release` checks that every pin resolves.

### Upgrade notes

- **The knowledge map ranks by words where it has no embedding endpoint.** With
  papaia-knowledge-map 0.4.0 the fallback for an embedding outage, and the ranking of a map
  without an endpoint, is a word matcher; its floor `KM_LEXICAL_ABSTENTION_THRESHOLD` now
  defaults to 0.3 (it was 0.2) and measures a share of words, not a cosine, so a value you
  calibrated before does not carry over. `KM_RANKING` (`auto`, `lexical`, `embedding`)
  chooses what ranks; `lexical` makes no embedding call at all.
- **After an upgrade in the management panel, the first `papaia-ctl` command on the host
  builds its runtime environment again.** It needs the package index, or `PIP_INDEX_URL` or
  `PIP_FIND_LINKS`, and write access to `tools/`: run `papaia-ctl doctor ctl_runtime` once
  after the upgrade, before a scheduled `backup` on the host needs it. **An installation that
  stays on 1.15.0**, because the upgrade in the panel failed or was rolled back, has to run
  `papaia-ctl setup -y` on the host first: until then `restore`, `status`, `doctor` and
  `backup` are refused there.
- **The state database of the RAG ingester moves forward only.** qdrant-ingest 1.5.0 moves it
  from schema version 6 to 7, and 1.4.0 refuses it afterwards. The restore point of
  `papaia-ctl upgrade` holds the volume `qdrant-ingest-state` and `rollback` puts it back; with
  `--no-backup`, back that volume up before the upgrade. No document is embedded again.
- **`papaia-ctl upgrade` does not confirm pairings.** The bill of materials of 1.16.0 lists 26
  pairings, 16 of them new: for Flow, Studio and the assistant, and for the workplace with the web
  search and the knowledge map. After the upgrade, `papaia-ctl pairing list` shows them
  and `papaia-ctl pairing confirm --approve-pairings=<sha256>` records them. While
  `approvals.four_eyes` is on, a pairing that writes then waits for `papaia-ctl pairing approve`
  by a second host account. A pairing with the ingester (`mcp-qdrant-ingest`) is not in the list:
  approve it by hand with its role (`docs/rag.md`, "The ingester's tool server").
- **Studio, Flow and the assistant: remove them before the upgrade, install them after it.** The
  suite lists Studio 0.3.0, Flow 0.3.0 and the assistant 0.2.0, and the upgrade from 1.15.0 stops
  at stage 0 while Studio 0.2.0 or the 0.1.0 of the other two is active. Their settings and
  volumes stay (`docs/deployment.md`, "Studio, Flow and the assistant on the way to 1.16.0").
- **Paperless 3.1.0 or older moves to 3.2.0 before the upgrade.** The bill of materials holds
  its `postgres:18.7` image with a newer digest, so stage 0 stops while such a version is active
  (`docs/deployment.md`, "Paperless before 3.2.0 on the way to 1.16.0").
- **The chat asks Firecrawl for API v2.** `FIRECRAWL_VERSION` in `ai/librechat/.env` has no
  effect any more. Only two cases need a step, both in `overlay/ai/librechat/librechat.yaml`:
  if `FIRECRAWL_API_URL` names a server of your own that serves only v1, set
  `webSearch.firecrawlVersion: "v1"`; if `webSearch.firecrawlOptions` there sets `parsePDF`,
  `storeInCache`, `maxAge` or `changeTrackingOptions`, take them out, because v2 refuses a
  request with them. Then run `papaia-ctl start`.
- **Distributed installations: copy the gateway's waiting audit rows first.** Where LiteLLM
  runs on another node than the controller, rows that earlier installs of the bundle replaced
  are readable only in its running container, and the upgrade removes it. Copy them before the
  next `start` on the earlier release and before the upgrade
  (`docs/audit.md`, "Rows of other nodes").
- **This installation keeps LiteLLM unless the switch is chosen.** A script that runs a first
  `setup`, on one host or distributed, and expects LiteLLM passes `--model-gateway=litellm`. Before a switch, read what
  agentgateway does not have (`docs/model-gateway.md`): nothing kept in LiteLLM's database
  moves, there are no budgets and no image generation, and Ollama's own API is not served. An
  upgrade whose switch cannot be made keeps LiteLLM and says why. A tool or workflow that
  calls `litellm.<domain>` with the master key moves to `agentgateway.<domain>/v1` with a key
  of `keys.yaml` before LiteLLM is switched off. With a reverse proxy of your own, remove its
  forwards to port 4000 of the gateway before the switch and confirm it with
  `--gateway-forwards-removed` or the upgrade's own question: calls through such a forward
  can be taken as calls from inside. agentgateway takes six blocks of `PAPAIA_SUBNET_POOL`
  more than LiteLLM, so a new installation does not fit a pool of 16 blocks.
- **Add-ons with a name of the suite run from the files of a release.** `qdrant`,
  `qdrant-connect`, `qdrant-ingest`, `paperless`, `paperless-connect`, `espocrm`,
  `papaia-studio`, `papaia-flow` and `papaia-assist` need exactly the files of a release that
  the bill of materials of suite 1.15.0 or 1.16.0 names; the add-on's `.env` and the data it
  keeps in its folder do not count. After the upgrade an installed one of an older version or
  with changed files is withheld: it stays installed and running, but is left out of the
  platform catalog, of "Mein Bereich" and of the realm sync, the clients and service accounts the
  sync made for it are switched off with their keys kept, and Paperless admits no name from its
  MCP server. The sign-in to the add-on's own pages stays on. The records of processing keep it
  and requests of persons ask it, but an erasure ends `partial` and the account stays. `doctor`
  (`addon_files`) names it, the files and what to do. A Paperless folder that the add-on's `.env`
  places inside the add-on, but not below `./data/`, now counts as files of the add-on: move it
  below `./data/` or outside. An add-on of your own cannot have a name the platform's naming
  register gives to the suite (`paperless-mcp-rbac` and the other image repositories,
  `papaia-kit`, `probe`): install it under another one.
  Bring add-ons of papaia-addons to 1.7.0 before the upgrade; take Studio, Flow and the
  assistant out before it and install their new versions after it. Studio 0.3.0 keeps its data
  files outside the add-on's folder, in `addon-data/papaia-studio/file-sources` of
  `PAPAIA_WORKSPACE_DIR`; where its `.env` still names `./file-sources`, move the files there and
  leave `PAPAIA_STUDIO_FILE_SOURCES_HOST_DIR` empty. `addon install`, `addon upgrade` and `addon
  rollback` refuse other files. A test installation lists its add-ons in
  `PAPAIA_UNVERIFIED_SUITE_ADDONS` (`docs/architecture.md`, "Names of the suite").
- **Data needs a confirmation of its files.** No bill of materials lists its repository, so it
  is withheld after the upgrade until you run `papaia-ctl addon install papaia-data
  --accept-unlisted-images` and `papaia-ctl addon start papaia-data`. The same holds for an
  add-on you run under the name `papaia-knowledge-map`; the knowledge map of the core (profile
  `knowledge-map`) is no add-on. The confirmation covers exactly the files of the module and is
  audited; `addon install`, `addon upgrade` and, from this release on, `upgrade
  --accept-unlisted-images=NAME` give it, for the files they showed and no others. Run them on
  the host: papaia-manager cannot install or upgrade Data.
- **A service account of an add-on holds roles of its own module only**, and `prefs-read`. An
  add-on that declares a role or an audience of another module is left out of the realm sync, its
  synchronized clients switched off, until the declaration is corrected; the rest of the realm is
  synchronized. The platform catalog refuses a foreign audience as before, and `start` stops
  there. `addon install` and `addon upgrade` refuse it. The upgrade from 1.15.0 does not check
  this: run `papaia-ctl doctor addon_files` after it. An add-on left out for a role stays in the
  catalog and in "Mein Bereich", where its calls fail. No add-on of the bill of materials
  declares one.
- **LiteLLM's Admin UI takes administrators only.** A person without the role
  `litellm-admin` or `papaia-admin` can no longer sign in to it, and only administrators make
  personal keys. Keys made before keep working; a script that made keys with a person's own
  key needs an administrator's.
- **LocalAI on a Mac (`LOCALAI_RUNTIME=native`): upgrade its backend too.** LocalAI 5.3.1 fixes
  high memory use in its llama.cpp backend, not in the server. `start` replaces the server and
  keeps the backend that LocalAI downloaded earlier. After the upgrade, run on the Mac, as the
  account that runs `papaia-ctl` and with the project name (`COMPOSE_PROJECT_NAME`) for
  `<project>`:

  ```bash
  cd "$PAPAIA_WORKSPACE_DIR/localai/<project>"
  LOCALAI_BACKENDS_PATH="$PWD/backends" DOCKER_CONFIG="$PWD/docker" \
    bin/local-ai-v5.3.1 backends upgrade
  launchctl kickstart -k "gui/$(id -u)/de.fidonis.papaia.<project>.localai"
  ```

  The LocalAI container needs nothing: `papaia-ctl upgrade` removes it, and the new one
  downloads the current backend at its first start. Where the checkout was moved without
  `upgrade`, the backend stays; `papaia-ctl stop --clean-up` before `start` replaces it.
- **A copy of the chat endpoint `Private-LLM` in an overlay** that repeats the former shipped
  entry, with `http://litellm:4000`, now shows a second endpoint of that name: remove it from
  the overlay of `ai/librechat/librechat.yaml`, or change its address.
- **The knowledge map records no question texts by default.** `KM_LEARNING_MODE` now defaults
  to `off` instead of `aggregate`, because masking does not catch names. Where the variable is
  set neither in `ai/knowledge-map/.env` nor in the root `.env`, the update changes the mode.
  Counts, abstention rates, the feedback of `report_outcome` and the suggestions that need no
  text (source of truth, declarations for undeclared servers) keep working. No new question
  texts reach the other suggestions (example questions, delimitations, gold questions) or the
  list of unanswered questions on the management page. New records keep the full time stamp
  instead of the day and remain personal data. Texts recorded before stay, and are still
  shown, until `KM_TELEMETRY_RETENTION_DAYS` (30) ends; delete them at once as described in
  `docs/knowledge-map.md` ("Refinement and telemetry"). Backups taken before still hold them.
  To record texts again, set `KM_LEARNING_MODE=aggregate` and run `papaia-ctl start`; names in
  questions can then be stored.
- **The workplace no longer offers `papaia-structured`.** As shipped it is the same model as
  `papaia-chat`, so persons had one model twice in the model choice. What persons chose before
  stays stored. From papaia-work 0.6.0 on such a choice counts as none, and the conversation
  goes on with the default model; an older papaia-work refuses further messages in a
  conversation held with `papaia-structured`, and a person who made it their default model
  cannot start a conversation from the start page. Where an installation gave
  `papaia-structured` a model of its own that persons should choose, set
  `WORK_EXTRA_MODELS=papaia-structured` in `infra/work/.env` and run `papaia-ctl start`; a list
  in `WORK_MODELS` must name it too. The alias stays for modules.
- **`papaia-chat` lists more features in the platform catalog.** papaia-flow binds the passed
  test sets of a language model step to the route of its alias, features included: releases with
  a step on `papaia-chat` report a changed model route after the upgrade and need their test
  sets run again.
- **`doctor siem` may name an audit source after the upgrade.** A source whose numbering
  started over earlier (an add-on installed again, or only its database restored) has had its
  rows acknowledged and dropped. From now on they are refused and wait in its outbox:
  `papaia-ctl audit continue --source=<source> --at=<number> --reason=<text>` stores them from
  there on.
  Rows dropped before are not recovered (`docs/audit.md`,
  [#988](https://github.com/Fidonis/papaia/issues/988)).
- **The workplace reaches the profile `rag` at its catalog addresses.** Since 1.15.0 the
  services of the profile sit on an internal network, and the workplace had no route to
  `https://qdrant-mcp-tls:8443/mcp` or `https://qdrant-ingest-tls:8443/mcp`. While `rag` and
  `work` run, the workplace's backend and the two TLS bridges now share an internal network of
  their own, `<project>-papaia-rag-work`; it opens nothing else of the profile. The network
  takes one more block of the address pool: an installation that sets `PAPAIA_SUBNET_POOL` and
  has no free block enlarges the pool **before** the upgrade, as described below
  ([#868](https://github.com/Fidonis/papaia/issues/868)).
- **The speech routes take every data class, and the workplace can use them.** With the
  profile `voice`, `voice-stt` and `voice-tts` change from the default class (`internal`) to
  `professional_secret`, since both engines run inside the stack, unless the overlay names a
  class for them; `PAPAIA_MODEL_MAX_CLASS` does not apply to them. The workplace's model key
  now holds both routes while the profile is on, and it offers dictation and reading aloud
  from papaia-work 0.6.0. Virtual keys that name no data class can use the two routes now.
  Where every other route is declared above the default, the class the chat names to the
  search server of `rag` rises with them, so the chat searches collections up to it; where
  that class was `public`, the model specs that name the server lose web search. LibreChat is
  not needed for the profile
  ([#956](https://github.com/Fidonis/papaia/issues/956)).
- **A new chat that searches the knowledge base no longer starts with web search.** While
  the chat's route class is above `public`, a model spec that names the search server
  `Qdrant`, itself or through `chat.default_mcp_servers`, gets no web search and no scraper
  from the installation defaults. A person can still switch the web search on in a chat, and
  a spec that sets `webSearch: true` or names `FirecrawlMCP` itself keeps them
  ([#862](https://github.com/Fidonis/papaia/issues/862)).
- **The chat names its route class to the search server of an add-on too.** With the add-on
  `qdrant` or `qdrant-connect`, the chat's entry `mcp-qdrant` now carries
  `X-Papaia-Route-Class` with the lowest route class of the chat's models, as the entry
  `Qdrant` of the profile `rag` does; until now the chat named none for it. From
  qdrant-mcp-rbac 0.7.0 on the server reads it: where a model route is `public`, the chat then
  finds only `public` collections; where every route is above `internal`, it also finds the
  collections above `internal` up to that class. The default of
  [#862](https://github.com/Fidonis/papaia/issues/862) covers this entry as well: while that
  class is above `public`, a model spec that names `mcp-qdrant` starts without web search
  and scraper unless it sets them itself. To keep another value, set the header under
  `mcpServers.mcp-qdrant` in the overlay of `ai/librechat/librechat.yaml`; the render and
  `doctor rag` report a value above the computed one ([docs/rag.md](docs/rag.md#route-class-of-the-chat),
  [#860](https://github.com/Fidonis/papaia/issues/860)).
- **Remove a `groups` mapper added by hand to `papaia-me` or `papaia-work`**, if one was added
  so that Studio or the search server of `rag` sees the person's groups: the exchange scopes
  carry them now (below). The sync leaves such a mapper, Keycloak joins both in one claim, and
  one without full paths puts short names beside the paths
  ([#965](https://github.com/Fidonis/papaia/issues/965),
  [#992](https://github.com/Fidonis/papaia/issues/992)).
- **Check the group grants on collections before the upgrade.** With the profile `rag`, the
  tokens that the workplace, Mein Bereich, the manager and Flow's engine use for the search
  server now name the person's groups. Grants for `group:/<path>` and the `acl_groups` of
  documents, which had no effect there, apply after the next `papaia-ctl realm sync`, write and
  manage grants included. The chat gets no groups
  ([#992](https://github.com/Fidonis/papaia/issues/992)).
- **The search server of `rag` has to be approved again in the workplace.** Its catalog entry
  `qdrant.collections` gets a role and a start page widget and with that a new content hash. A
  module that bound an approval to that hash asks for it again
  ([#869](https://github.com/Fidonis/papaia/issues/869)).
- **Modules write into shared collections of `rag` only up to `internal`.** The operations
  `upsert_documents` and `upsert_points` of `qdrant.collections` now have the highest data class
  `internal` instead of `confidential`. Modules that go by the class of the catalog, such as the
  workplace, refuse these writes from a conversation above `internal`. The search server does not
  check this class itself, and the chat (LibreChat) does not go by it: there a person with a
  write grant writes as before. Reading, the person's own documents and the jobs of the ingester
  are as before. The search server has to be approved again, as above
  ([docs/rag.md](docs/rag.md#operations-of-the-search-server)).
- **Entries below a data class ceiling get a new content hash.** With the field
  `data_class_declared` (below), the hash of a catalog entry that has a confirmed ceiling
  changes, at this upgrade and again when a reader that holds the field back is installed or
  removed. A module that bound an approval to the hash of such an entry asks for it again.
  Installations without a ceiling are not affected
  ([#623](https://github.com/Fidonis/papaia/issues/623)).
- **The workplace sends typed text as `internal` by default.** It separates the data class of
  typed messages and notes (`WORK_TEXT_DATA_CLASS`, default `internal`) from the one of
  uploaded files and tables (`WORK_FILE_DATA_CLASS`, default `professional_secret`), from
  papaia-work 0.6.0 on.
  Every model route of class `internal` or higher, also one of an external provider, now
  receives typed text that the gateway refused before. A route up to `internal` still refuses a
  conversation that holds a file, mail or a higher tool result. Typed text can also reach a
  search query while web search is on. An installation that set `WORK_INPUT_DATA_CLASS` keeps
  that value for text and files. To keep the former behaviour, set
  `WORK_TEXT_DATA_CLASS=professional_secret` in `$PAPAIA_CONFIG_DIR/infra/work/.env`, then run
  `papaia-ctl start` ([#939](https://github.com/Fidonis/papaia/issues/939)).
- **Every installation gets the network and the parser for document text.** The profile `work` now
  brings `papaia-extract` and Apache Tika, with or without `rag`: an image of 2.1 GB, about 0.9 GB
  of memory at rest and up to about 2 GB while scans are read. Their internal network
  `papaia-extract-net` takes one more block of the address pool. An installation that sets
  `PAPAIA_SUBNET_POOL` and has no free block, such as one with a pool of 16 blocks (/20) and
  an add-on or an exit (SIEM, federation, a model server outside the installation),
  enlarges the pool **before** the upgrade: `papaia-ctl setup --subnet-pool=CIDR`, `papaia-ctl
  stop --clean-up --addons`, `papaia-ctl start` (`docs/network.md`); otherwise `start` refuses
  after the upgrade ([#924](https://github.com/Fidonis/papaia/issues/924)).
- **Without root, the upgrade that first brings papaia-work 0.6.0 stops once at the
  workplace.** With the profiles `work` and `lifecycle` on one host and `PAPAIA_BACKUP_DIR` set,
  on Linux without root, the TLS and audit keys of the workplace still belong to the user of its
  image, and only root can hand them to the account the workplace then runs as. The upgrade ends
  with exit 3 and keeps its write lock: run `sudo tools/papaia-ctl pki renew`, then `papaia-ctl
  upgrade --resume`; running `pki renew` before the upgrade does not help. An upgrade started
  from this release on says so before it stops anything
  ([#1015](https://github.com/Fidonis/papaia/issues/1015)).
- **Web search is the profile `web-search` and runs without the chat.** An installation with
  web search gets the profile at the upgrade. `librechat-websearch` now holds only the chat's
  Firecrawl tool server and the reranker; a Compose override or script of your own that
  addresses SearXNG or Firecrawl by the old profile names `web-search`. Switching the chat
  off leaves web search on while the workplace runs; `--no-web-search` switches it off.
- **An installation with web search also starts `mcp-websearch`** for persons of the
  workplace. Nobody reaches it before the pairing `papaia-work -> mcp-websearch` is confirmed
  (`papaia-ctl pairing approve --client=papaia-work --audience=mcp-websearch --effects=rx`)
  and a workplace administrator approves the server.
- **The manager's API is addressed over TLS.** The platform catalog names the upload operation
  `rag.uploads` as `https://manager-tls:8443`, a TLS bridge that runs with the profile
  `manager` (certificate of the platform PKI, issued by `papaia-ctl start`). A counted pairing
  with `papaia-manager-api` puts the bridge on the calling add-on's network instead of
  `papaia-manager`: an add-on that has `http://papaia-manager:8000` written down takes the
  address from the catalog and trusts the platform CA. With `PAPAIA_PKI_MODE=external` supply
  the certificate below `pki/external/core/manager-tls/` before the upgrade
  ([#952](https://github.com/Fidonis/papaia/issues/952)).
- **The account `admin` of an existing installation still cannot grant a delegation** to
  papaia Flow or the assistant, nor open the account page of the sign-in service. The upgrade
  does not change its roles. To use this account for either, add the role
  `default-roles-papaia` to it once, with the commands in `src/infra/keycloak/README.md`,
  "Realm account". Accounts created in papaia-manager or in Keycloak are not affected.

### Added

- **agentgateway is the model gateway of a new installation** (`PAPAIA_MODEL_GATEWAY`). A
  first `setup` chooses it and leaves LiteLLM off; an installation from before keeps LiteLLM,
  and `upgrade` offers the switch with "no" as its default. `setup --model-gateway=litellm`
  switches back, and LiteLLM can be switched off and its database purged. The chat, the
  reranker and the knowledge map call agentgateway with keys of their own; an add-on that
  still holds LiteLLM's master key reaches embedding and rerank models there, from inside the
  installation only. The public address of the models is `agentgateway.<domain>/v1` (port 8201
  with direct port access), with a key per caller; the keys of the core's own consumers are
  refused there. This holds for a new distributed installation too; one from before keeps
  LiteLLM until it is switched (`docs/model-gateway.md`, "Which gateway serves the consumers",
  [#1009](https://github.com/Fidonis/papaia/issues/1009)).
- **agentgateway in a distributed installation.** A first `setup` of one chooses it
  (`--model-gateway=litellm` decides otherwise). It takes LiteLLM's node unless placed
  itself, the other nodes keep calling `http://litellm:4000` through the link, and restore
  points keep the database of the switched-off gateway. A distributed installation runs one
  of the two gateways, never both: the next `start` after a switch removes the containers of
  the other one, its database and keys stay. Run `model-gateway migrate-report` before the
  switch (`docs/distributed.md`, "The model gateway").
- **The model gateway answers to `model-gateway`** (add-on contract generation 32). The
  services of the stack call `http://model-gateway:4000` (`PAPAIA_MODEL_GATEWAY_URL`), an
  add-on may name `model-gateway` under `networks.attach` and `networks.isolated`, and
  `litellm` keeps working. In a distributed installation the address stays
  `http://litellm:4000` (`docs/model-gateway.md`, "The name of the gateway").
- **`model-guard` checks the calls to agentgateway** (profile `agentgateway`): platform halt,
  class guard and its audit rows, for the same module keys as with LiteLLM. With the profile
  `memory`, the new processor `papaia-memory-gateway` adds the memory to a request. Six refusal
  codes come with the guard: `unknown_key`, `key_file_unavailable`, `route_refused`,
  `invalid_request`, `request_too_large` and `guard_unavailable` (`docs/model-gateway.md`,
  "agentgateway").
- **A request log for agentgateway** in its own PostgreSQL (profile `agentgateway`): metadata
  only, the person as a pseudonym, kept `PAPAIA_MODEL_USAGE_RETENTION_DAYS` days (90).
  `person export` and `person erase` cover it, erased rows are deleted again after a
  restore, `doctor model_usage` checks it and the manager's analytics request answers from it
  (`docs/model-gateway.md`, "Usage and personal data").
- **agentgateway runs without LiteLLM.** `papaia-ctl` then makes the module keys itself, and keys LiteLLM made stay valid. It also
  serves declared inference hosts and the hosted test model, through `papaia-egress`
  (`docs/model-gateway.md`, "Without LiteLLM").
- **A model file and a key file of the operator** under `overlay/ai/model-gateway/`: models
  with a fixed set of fields for both gateways, and keys of agentgateway for tools of your
  own. A model names a key variable only where that key belongs, and removing the line of a
  key revokes it. `papaia-ctl model-gateway migrate-report` lists what LiteLLM holds in its
  database (`docs/model-gateway.md`, "Models and keys of your own").
- **The administration UI of agentgateway behind the sign-in of the realm** (profile
  `agentgateway`): read-only, for the new realm role `agentgateway-admin`, part of
  `papaia-admin`, at `AGENTGATEWAY_PUBLIC_URL` (`agentgateway.<domain>`, or port 8201 with
  direct port access). The gateway signs in to its database with a role of its own instead of
  the superuser (`docs/model-gateway.md`, "Administration UI").
- **A memory for the company, teams and persons** (core profile `memory`, off until
  `papaia-ctl setup --memory`). The model gateway adds rules and facts of the company, of the
  person's teams and of the person to a request, as far as the data class of the model route
  allows. Persons keep their entries in Mein Bereich; holders of the new realm role
  `memory-editor` keep those of the company and the teams in the manager. Learning from
  conversations is a switch of its own and off (`papaia-ctl settings set memory.learning on`).
  Settle the legal basis, the information of the persons and the co-determination of a works
  council before (`docs/memory.md`, ADR 0052).
- **The knowledge map in the platform catalog.** While the profile `knowledge-map` is on,
  `platform/services.json` lists its tool server as the entry `knowledge-map` (audience
  `mcp-knowledge-map`, persons only, every operation with its effect and data class); with
  the profile off it is not listed. With that, an administrator can release the map for the workplace: `papaia-ctl pairing approve
  --client=papaia-work --audience=mcp-knowledge-map --effects=rx`, then `papaia-ctl start`, and
  a workplace administrator approves the server. A person then asks `find_knowledge_source`
  there and sees what the roles in the exchanged token allow; a reader role that only entries of
  the map ask for is named with the pairing (`--roles`). The workplace offers
  `find_knowledge_source` only while its knowledge map binding (`WORK_KNOWLEDGE_MAP_BINDING`) is
  off, which is the default. LibreChat keeps its direct path, its
  server entry and its allow-list entry. One default changes: `chat.default_mcp_servers` now
  treats `KnowledgeMap` as data class `internal`, as the catalog describes it, instead of
  `professional_secret`. The entry also declares `describe_access`, `check_access` and
  `list_candidates`, which papaia-knowledge-map offers from 0.4.0 on, the release the core
  pins. The entry declares no `storage`: the
  routing telemetry is personal data, but the schema then asks for a per-person export that
  cannot exist, so enter it in the record of processing by hand
  ([#927](https://github.com/Fidonis/papaia/issues/927)).
- **A workflow can read the knowledge base without a person.** The core registers Flow's
  service account `svc-flow-knowledge` and lets exactly this declared account hold the
  audience `mcp-qdrant` of the search server, which admits persons only, while it declares
  the effect `read` and no role, on the search server of the profile `rag` (the add-ons
  `qdrant` and `qdrant-connect` leave the audience closed to it). The search server limits
  it to reads through its client effects and returns only collections the account holds a
  grant on; the grant to
  `user:<user id>` stays the administrator's step, and `service-account list` now shows that
  id. While the account holds the audience, its scope maps no role of a pairing, for the
  other clients of the audience as well: the account's user keeps the default roles of the
  realm, and a mapped role would open every grant to that role
  ([docs/rag.md](docs/rag.md#workflows-that-read-the-knowledge-base),
  [#1000](https://github.com/Fidonis/papaia/issues/1000)).
- **The person's own documents on the workplace's start page.** With the profile `rag` the
  catalog declares the widget "Meine Dokumente" and the role `rag-user` ("Use the knowledge
  base"), which decides who sees it. The number shows where the workplace holds the search server
  up to `personal` (`docs/rag.md`, [#869](https://github.com/Fidonis/papaia/issues/869)).
- **Clearing one person's history in the workplace.** `papaia-ctl work clear-history <email>`
  removes the conversations of an account with their messages, files and tool results, with
  `--dry-run` for the counts, `--before=YYYY-MM-DD` and `-y`; the account, its settings,
  connections, mail accounts and analyses stay. It needs papaia-work 0.6.0 or later and the
  bundled Keycloak, and leaves an audit row with the counts
  ([#957](https://github.com/Fidonis/papaia/issues/957)).
- **A retention period for the workplace.** `WORK_RETENTION_DAYS` in
  `$PAPAIA_CONFIG_DIR/infra/work/.env` (default `0`: none) deletes conversations and analyses
  without activity for longer, from papaia-work 0.6.0 on
  ([#957](https://github.com/Fidonis/papaia/issues/957)).
- **Settings of the workplace for answers and files.** From papaia-work 0.6.0 on,
  `$PAPAIA_CONFIG_DIR/infra/work/.env` takes `WORK_TOOL_CHOICE` (the automatic choice of tool
  servers, one model request more for each question), `WORK_CALCULATION_TOOLS`,
  `WORK_OWN_PRESETS` (presets people write for themselves), `WORK_TURN_TOKEN_BUDGET` (tokens one
  answer may use), `WORK_FILE_MAX_BYTES` and `WORK_FILES_PERSON_MAX_BYTES`. The defaults are those
  of the workplace ([docs/configuration.md](docs/configuration.md)).
- **Page numbers for documents and an embedding model for the workplace.** `papaia-extract`
  answers `page_offsets` for a PDF, where its pages lie in the text, and the key of the
  workplace holds `papaia-embed` where the gateway has that route. papaia-work 0.6.0 uses both
  to search long attached files and to name file and page; `WORK_FILE_SEARCH=off` switches the
  search off. Where the route takes the class of files, the workplace sends the stored files to
  it after the start ([papaia-work#74](https://github.com/Fidonis/papaia-work/issues/74)).
- **Web search for persons of the workplace**, with and without LibreChat: a server of the
  core with its own audience that offers `web_search`, checks the person's token and writes
  one audit row per search without the search text. New setting `work.web_search_default`
  (off under `kritis` while unset). See `docs/web-search.md` and ADR 0051
  ([#925](https://github.com/Fidonis/papaia/issues/925)).
- **The knowledge base in a person's information and erasure request.** With the profile
  `rag`, `papaia-ctl person export` holds the documents of the person's own collection of the
  search server and the grants that name the person, and `person erase` removes the
  collection, its meta entry and those grants before it deletes the account. The erasure has
  no journal entry yet: a restore of Qdrant from before it brings the documents back.
  Documents of shared collections are named, not removed (`docs/person-requests.md`,
  [#866](https://github.com/Fidonis/papaia/issues/866)).
- **The platform catalog says when the operator lowered a data class.** An operation or event
  below a confirmed ceiling now names the class its module declared (`data_class_declared`)
  beside the effective `data_class_max`. The field is left out, and the lowered class applies
  as before, while a reader with a papaia-kit before 0.4.0 is installed: the add-on
  Data, Assist before 0.2.0, Studio before 0.3.0 and Flow before 0.2.0.
  The documentation now says that a ceiling needs a second host account only while
  `approvals.four_eyes` is on ([#623](https://github.com/Fidonis/papaia/issues/623)).
- **Presets for the workplace.** An add-on declares presets (instructions, tools, model) in its
  manifest under `work.presets` (contract generation 31), and the operator places own ones in
  `$PAPAIA_CONFIG_DIR/overlay/platform/presets/`. The core renders them into
  `platform/presets.json` for the workplace (`WORK_PRESETS_FILE`, read by papaia-work 0.6.0 and
  later). `addon install` and `addon upgrade` refuse presets of a wrong form or size, with an id
  that is taken or a tool nothing declares. An older core ignores the block, so the add-on
  stays installable there; the files for LibreChat are unchanged
  ([#955](https://github.com/Fidonis/papaia/issues/955)).
- **Start page widgets in the platform catalog.** `platform/services.json` now carries the
  `widgets` an add-on or core profile declares in `exposes`, so a workplace that renders them can
  show them, and the roles a widget names are part of the token scope of the workplace. A widget
  must name an operation of its own entry with effect `read`, roles the manifest declares and
  carry an `input` that has a JSON form. Another widget is left out of the catalog with a
  warning, so an add-on that is already installed keeps running; `addon check` names it, and
  `addon install` of a new version and `addon upgrade` refuse it. A module that reads the
  catalog with a kit older than 0.4.0 refuses a catalog that carries a widget: while such a
  module is installed, no widget is rendered and the render warns with its name. That is
  an active add-on out of Data, Assist before 0.2.0, Studio before
  0.3.0 and Flow before 0.2.0. An entry with widgets gets a new content hash when such a module
  is installed or removed, and a module that bound an approval to that hash asks for it again
  ([#938](https://github.com/Fidonis/papaia/issues/938),
  [#966](https://github.com/Fidonis/papaia/issues/966)).
- **Outlines, quotation checks and search options of the search server.** The catalog entry
  `qdrant.collections` declares `outline_document`, `check_quotes` and the optional
  parameters `mode`, `rerank`, `max_per_document` and `phrase` of qdrant-mcp-rbac 0.8.0; the
  three searches that take them have version 2. The entry's `content_hash` changes, so
  modules that approved the search server ask for a new approval (`docs/rag.md`).
- **Roles a new version of an add-on drops can be deleted.** `papaia-ctl addon upgrade` and
  `addon rollback` list a realm role the version they switch to no longer declares, with the
  users and groups that hold it, and delete it once that version runs, only after confirmation
  on a terminal or with the new `--delete-roles`, never through `-y`. Without it the role and
  its assignments stay. A role is deleted only when a register gives it to the add-on, the
  core created it for the add-on and nothing else installed needs it, and only once no
  container of the version before can be left; a distributed installation keeps the roles.
  Without a terminal the list of roles gives numbers only, and `--delete-roles` stops before
  anything changes where the roles cannot be listed, both for `addon uninstall` too
  (`docs/addon-names.md`, [#903](https://github.com/Fidonis/papaia/issues/903)).
- **Add-on names are checked after a restore.** The first realm sync after a restore of the
  configuration or of Keycloak's database reports where the realm and the records of the core
  differ: unknown names in the realm, missing ones, and objects of an uninstalled add-on whose
  name is held. It deletes nothing ([#903](https://github.com/Fidonis/papaia/issues/903)).
- **Tokens exchanged for papaia Studio name the person's groups.** A token that Mein Bereich or
  the workplace exchanges for `papaia-studio` or `papaia-studio-builder-mcp` carries the claim
  `groups` with full paths, as a token of the Flow console does, so their lists show what is
  shared with the person's teams also before a first sign-in to Studio. Tokens for other
  audiences get no groups from their scope. The level of qualification reaches these tokens as
  the group `papaia-studio-q<level>` (read by papaia Studio 0.3); the user attribute `ty_qual` is
  not mapped. The next `papaia-ctl realm sync` adds the mapper to the two scopes and removes
  nothing an operator set on a client, group or account (`docs/architecture.md`,
  [#965](https://github.com/Fidonis/papaia/issues/965)).
- **`addon uninstall` and `addon forget` keep a role a knowledge source names.** A role that a
  knowledge source of another add-on lists is not deleted, and a reference that cannot be read
  keeps the role too ([#903](https://github.com/Fidonis/papaia/issues/903)).
- **Text of documents and pictures for the workplace.** `papaia-extract` takes a PDF, an office
  file, a picture or a text file and returns its text, scans and pictures by OCR in German and
  English, within limits for size, pages and time, without keeping anything. The workplace's
  backend finds it as `WORK_EXTRACT_URL`; `papaia-ctl doctor extract` checks it
  (`docs/extraction.md`, ADR 0050, [#924](https://github.com/Fidonis/papaia/issues/924)).
- **Further models for the workplace.** `WORK_EXTRA_MODELS` in
  `$PAPAIA_CONFIG_DIR/infra/work/.env` names chat models of the gateway, each starting with
  `papaia-`, that the workplace may use besides `papaia-chat` and `papaia-structured`. `start`
  adds them to the key of the workplace and refuses a name that is no chat model of the gateway
  before it starts anything; `papaia-ctl doctor model_gateway_classes` reports a named model that
  has disappeared. The class of the route applies as for every model, and a new conversation
  still starts on `papaia-chat`. Without the setting nothing changes
  (`docs/model-gateway.md`, [#926](https://github.com/Fidonis/papaia/issues/926)).
- **The ingester's tool server over TLS.** With the profile `rag`, `qdrant-ingest-tls` stands
  in front of the ingester, and the catalog entry `qdrant.ingest` names
  `https://qdrant-ingest-tls:8443/mcp` with a certificate of the platform PKI, as
  `qdrant-mcp-tls` does for the search server. A pairing of `flow-engine` with
  `mcp-qdrant-ingest` puts the bridge on papaia Flow's link network. The chat keeps the plain
  address inside the stack (`docs/rag.md`, ADR 0048,
  [#868](https://github.com/Fidonis/papaia/issues/868)).
- **The knowledge map takes data class, read roles and last run of a RAG collection from
  papaia-manager.** With a current `platform/rag-collections.json` the entry
  `rag.<collection>` carries `data_class`, is visible to the roles that may read the
  collection and names the last successful ingest run. A missing, stale or unreadable file
  leaves the entry as before, and `doctor rag` says so. A manager release that writes the
  file is needed; the contract is in `docs/knowledge-map.md`
  ([#951](https://github.com/Fidonis/papaia/issues/951)).
- **An erasure in the workplace survives a restore, from papaia-work 0.6.0 on.** With the
  profiles `work` and `lifecycle` on one host, the workplace keeps an erasure journal at the
  backup target. `restore`, `rollback` and `recover-snapshot` leave its replay due, and
  `start` applies it to the database before the workplace comes up; a replay that fails, or a
  journal that is gone, keeps the workplace down and ends `start` with exit 3. Its service
  then runs as the account that owns the configuration directory (on Linux without root,
  `sudo tools/papaia-ctl pki renew` hands its keys to that account once), with the volume
  `work-erasure` for its own copy of the journal; of `state/` it reads only copies of the halt
  file and the write lock (`state/signals/`). A person erased while no journal was kept is in
  none: erase that person again after restoring an older point. With an older pinned version
  nothing changes; with the profile `lifecycle` on in an installation on one host, `doctor
  erasure_journal` says that a restore can undo an erasure there. From 0.6.0 on it also says
  so with the profile off, without `PAPAIA_BACKUP_DIR` and in a distributed installation
  ([#521](https://github.com/Fidonis/papaia/issues/521),
  [#1015](https://github.com/Fidonis/papaia/issues/1015)).
- **An inference host of your own in a distributed installation.** A host declared in
  `PAPAIA_MODEL_TRUSTED_ENDPOINTS` is no longer refused there while LiteLLM runs on the controller
  node: the controller starts LiteLLM behind `papaia-egress`, and `papaia-ctl topology firewall`
  lists the connection to the model server. With LiteLLM on another node, as in both presets, the
  route stays refused ([#829](https://github.com/Fidonis/papaia/issues/829)).

- **Data classes for models of LiteLLM's database.** `PAPAIA_MODEL_DATABASE_ROUTES` in the root
  `.env` gives a model registered in the admin interface a class, `internal` at most, so virtual
  keys can call it. Until now every render dropped such a route from `model-routes.json`
  (`docs/model-gateway.md`, "Data class of a route").
- **Persons read the name of the model that answers.** The render writes the models behind the
  aliases to `platform/model-names.json`, without addresses or keys, and the workplace shows them
  from papaia-work 0.6.0 on instead of `papaia-chat`. It could not ask the gateway: a module key
  opens no information route. With the same file it notices another model behind `papaia-embed`
  and knows which models see pictures (`docs/model-gateway.md`, "Names persons read").
- **Access facts per tool server of the chat in the knowledge map's `lints.yaml`.** The new
  block `servers`, keyed by the id the manifests use, says for every server how it signs in,
  whether free chat offers it and which entries it reaches, never a credential value. A model
  in `governance.yaml` may name its `operator`
  ([#1006](https://github.com/Fidonis/papaia/issues/1006)).
- **No routing telemetry of the knowledge map by default under professional secrecy.**
  `PAPAIA_PROFESSIONAL_SECRECY=true` in the root `.env` makes 0 the default of
  `KM_TELEMETRY_RETENTION_DAYS`; a value set there or in `ai/knowledge-map/.env` wins, and
  other installations keep 30 days. It deletes no record
  ([#1007](https://github.com/Fidonis/papaia/issues/1007)).
- **Declared list items an override of the knowledge map leaves out are reported.** A low
  finding per entry names them; `accepted_omissions` in `overrides.yaml` accepts the state
  until the declaration changes ([#1008](https://github.com/Fidonis/papaia/issues/1008)).
- **Another model behind an alias can be noticed.** Every entry of `platform/model-names.json`
  carries `target`, a digest of what answers behind the alias: provider, model, address and order
  of its deployments and fallbacks, without keys and URL user parts. It changes with the model or
  the endpoint and stays through restarts and renders. It is keyed with a new key of the
  installation (`security/model-names-hmac.key`, part of the backup). An alias whose requests can
  reach a model the model list does not hold is left out of the file, and persons read the alias.

### Changed

- **Breaking change for distributed installations with the profile `lifecycle`: the core start
  gate stays closed where a replay cannot run.** After a restored server snapshot, and after a
  restore that replaces Keycloak's database, also when nothing was erased since: where
  `papaia-replay` cannot reach or sign in to a backend the installation has (chat database or
  model gateway), its job answers as failed and the start gate stays closed (`replay_failed`).
  This is the case on another node than the controller, and on the controller for a backend that
  runs elsewhere. A backend the installation does not have is reported with nothing deleted.
  `start` now sets up the chat role of `papaia-replay` there too, where both run on the
  controller. Where a job cannot run in the installation at all, two administrators can open the
  gate without it after checking by hand (`papaia-ctl startgate open --unreplayed`); `doctor
  startgate` warns until the checks are acknowledged. Where this applies, `restore` says so
  before its confirmation. Read `docs/replay.md`, "Distributed installations", before a restore.
  Installations on one host are not affected
  ([#1047](https://github.com/Fidonis/papaia/pull/1047)).
- **The render registers the model gateway's callbacks itself**, the same ones in the same
  order on every installation (`docs/model-gateway.md`, "No stored contents").
- `papaia-chat` lists `json_schema` and `json_object` in the platform catalog while
  `papaia-structured` leads to the same deployments, so a module needs one alias for both.
- The Tika server is the `-full` image with an OCR engine; the ingester and the search server read
  their files as before. It now runs read-only with a memory limit (`QI_TIKA_MEM_LIMIT`, default
  6 GB), and `QI_TIKA_HEAP` (default 2 GB for each of its JVMs) takes effect again, which it had not
  with Tika 4. Until now a parser took up to 18 % of the host's memory instead; a RAG catalog with
  very large files may need a higher value, with `QI_TIKA_MEM_LIMIT` raised along with it, as the
  heaps of the five JVMs together can exceed the container limit.
- The core vendors papaia-kit 0.6.0, and the image of the web search is built with it. The
  naming register of this release lists the names the core carried itself until now
  (`mcp-websearch`, `papaia-memory`, `memory-editor`, `rag-user`, `svc-flow-knowledge`), so
  the realm sync takes them from the register.
- **Third-party images are updated.**
  - Firecrawl 2.11.989 (was 2.11.987).
  - LibreChat's RAG API v0.10.0 (was v0.9.2): error answers carry a fixed text instead of the
    cause, and a failed search no longer writes the question to the log.
  - LiteLLM 1.115.1 (was 1.114.2). Its new chat and its artifacts would keep contents in the
    gateway's database. The shipped configuration sets both to off, and the Admin UI cannot
    turn them on (`docs/model-gateway.md`, "No stored contents").
  - LocalAI v5.3.1 (was v5.2.0) for the CPU image, the five GPU variants and the native runtime
    on Apple Silicon.
  - The MCP server of Firecrawl is the build of 28 December 2026, after 3.47.0 (was 3.47.0).

### Fixed

- **Other modules link to the pages of Mein Bereich.** The catalog listed Mein Bereich
  without the addresses of its pages, so no link to one of them resolved: the page "In my
  name" had no button to grant or renew a delegation, after a grant the person did not come
  back to it, and papaia Assist showed no way to memory, reminders and notifications there.
  The next `start` or `papaia-ctl catalog render` writes the addresses.
- **The knowledge map ranks by meaning with agentgateway too.** It asked for the embedding
  model `nomic-embed-text`, which agentgateway refuses when it has no route of that name, and
  then ranked by words only. While `KM_EMBEDDING_MODEL` is not set and that model is not served,
  it now gets an embedding route inside the installation, and `papaia-embed` in any case where
  that one is inside. No route to an outside provider is chosen, because the questions of
  persons would go there (one you named `nomic-embed-text` is used as before): `doctor
  model_gateway` names the map that ranks by words only and the setting that changes it. A
  value of your own is not changed, and with LiteLLM nothing changes
  (`docs/model-gateway.md`).
- **Deleting data after a restore deletes it, and says so when it does not.** A restore created its
  volumes without the labels of Compose, and Compose from 5.7 on leaves such a volume out of
  `down -v`: `addon uninstall --purge-data` reported success while the databases of the add-on
  stayed. The same held for `uninstall --clean-up` and `stop --clean-up --volumes
  --profiles=LIST`, and with any Compose for a volume that was still in use. The three commands
  now delete the volumes the Compose files declare by their real names, and check. One that stays
  is named with its reason, and the command does not end with success (exit 3, `uninstall` 1); an
  add-on then stays installed, so the command can run again. A volume that is external, that
  another installed module uses or that belongs to another Compose project is never deleted, also
  not by an older Compose, which would. A restore on one host now creates volumes with the
  labels.
  **Look for leftovers if you deleted data after a restore:** `docker volume ls --filter
  name=<project>_` lists the volumes of a project (it finds the text anywhere in the name), and
  the README says how to tell which are left over ("Deleting the data of an add-on").
- **An add-on that calls `litellm` is not warned about while agentgateway answers there.**
  Without LiteLLM, `addon install` and `addon check` named the profile `litellm` as inactive and
  `doctor` a neighbour that does not run, although agentgateway answers to that name. `doctor`
  now checks agentgateway in its place. With no gateway on, the warning stays.
- **The refusal of the Qdrant add-ons next to the profile `rag` names the way.** It says to run
  `papaia-ctl setup --no-rag` and `papaia-ctl start` first, and that the volumes of the built-in
  search and their data stay.
- **A core module that was switched off is not started again.** After `setup --no-rag` the next
  `start` removed the containers of the search server and the ingester, revoked their model keys
  and then started both again. With `PAPAIA_SUBNET_POOL` their networks came back outside the
  pool, and the `start` after that stopped with exit 2. The keys are still revoked and leave the
  settings. The workplace behaved the same; a distributed installation reported the module as
  still running with the old key. A release without this fix that already refuses to start is
  repaired with `papaia-ctl stop --clean-up --addons`,
  `papaia-ctl stop --clean-up --profiles=rag` and `papaia-ctl start`, in this order.
- **`stop --clean-up` takes services of a switched-off profile down too.** Without `--profiles`
  it left their containers and networks and still reported success, so a `start` that refused
  over such a network named a command that did not remove it. Volumes stay, and with
  `--profiles=LIST` only the named profiles are taken down, as before.
- **`addon forget` says what is possible where papaia-connect keeps the name held.** It refuses
  an add-on with a service account while `connect` is on, because the next holder of the name
  would take over its bindings. The message and the README now say so, and that the same add-on
  can be installed again under the name unless it came from a local directory with names of its
  own (README, "Names of an uninstalled add-on").
- **The first steps after `setup` name the embedding model for the gateway in use.** The
  printed step and the README spoke of LiteLLM only. On a new installation with agentgateway,
  LibreChat's file search answered with an error until `RAG_EMBEDDINGS_MODEL` in
  `ai/librechat/.env` (default `nomic-embed-text`) named an embedding route of the gateway. The
  step now names the file, the setting and a route that exists, and `doctor model_gateway`
  warns about it with agentgateway. The setting is not changed by itself: files embedded with
  another model have to be embedded again (README, "RAG system").
- **The first start no longer reports the values `setup` generated as keys that are too short.**
  The settings of the search server and the ingester hold such a value until the same start
  makes their model keys. A value that was typed is still reported.
- **`rollback` takes the running release down before it moves the checkout.** With
  `PAPAIA_SUBNET_POOL` a rollback stopped half-way when an add-on had been installed after the
  upgrade: the release it goes back to left the network of that add-on in place, and its start
  refused over it ("overlaps the Docker network", post-restore still due). Without a pool, or
  without such an add-on, the rollback went through. The running release now removes the
  containers and networks of the core and its add-ons first, never a volume and never
  another project, also after an interrupted upgrade or without a usable `src/.env`. What cannot
  be removed stops the command before the checkout, and a second `rollback` finishes it. It names
  the add-ons the restore point does not hold, whose data goes, before the confirmation, and
  prints the end of the upgrade as local date and time. The ways back printed step by step start
  with `papaia-ctl stop --clean-up --addons` (README, "rollback").
- **`rollback` deletes the volumes only the newer release knows.** The release it goes back to
  deletes the volumes of its own Compose files, so for example the databases of agentgateway and
  of the profile `memory` stayed, with data of persons, and a second upgrade found them with
  passwords that no longer fit. `rollback` now names the volumes of the core that neither the
  restore point nor the older release knows before the confirmation, and deletes them once the
  checkout has moved. A module's own copy of its erasure journal (`work-erasure`) stays, as with
  `restore --restart-clean`. A volume that cannot be deleted is named with the command, and the
  rollback goes on.
- **`rollback` says when the older release will ask for `recover-snapshot` by mistake.** With the
  profile `lifecycle` on, a rollback to a release up to 1.15.0 says so before the confirmation
  (see the known issue below).
- **The model gateway's waiting audit rows stay on their node.** In a distributed installation
  whose gateway runs on another node than the controller, each install of that node's bundle
  (every `start`) replaced the rows of refused requests that waited there with empty files.
  Releases 1.10.0 to 1.15.0 are affected. The rows stay on the node now; they are still not
  delivered to `papaia-audit` from there.
- **`person erase` keeps the chat account ids until the model gateway has erased under
  them.** When the gateway did not answer, the chat accounts were already gone, and a later
  request reported done while the gateway kept its records under their ids. The ids are now
  written to `state/person-chat-ids/` before the chat deletes, and removed once chat and
  gateway have erased. Records left behind by a request affected before this change are not
  found by a new request. A root run also hands `state/` to the owner of the configuration
  directory, `doctor model_usage` names a damaged ledger of erasures, and the gap of chat ids
  in the request log of agentgateway is named only where the chat ran beside the log
  (`docs/person-requests.md`).
- **The quick start says how to check a download and names the address pools before the first
  `setup`.** The release tags are not signed; the README now shows how to check the signature
  of the bill of materials and the files against the commit it names, with `openssl` and
  `git`. It tells to decide `--subnet-pool` before the first `setup`, names both error texts of
  used-up address pools, and reads the first passwords with anchored `grep` commands: the
  former ones also printed a comment line of the same file
  ([#991](https://github.com/Fidonis/papaia/issues/991)).
- **Group rights on collections reach a person who searches from the workplace or Mein
  Bereich.** Tokens exchanged for `mcp-qdrant` name the person's groups with full paths; before,
  a group's grant had no effect there, and nothing was shown to the wrong person
  ([#992](https://github.com/Fidonis/papaia/issues/992)).
- **The entry slug of an event provider matches Flow's link name** for an id with `_`. No entry
  of the core or of an add-on with events has one
  ([#975](https://github.com/Fidonis/papaia/issues/975)).
- **Persons can decide the approvals of papaia Flow.** The core ignored `decision_clients` of
  an add-on's manifest, so the scope `flow:approval.decide` never existed, every decision was
  refused, and a scope created by hand went with the next `start`. The realm sync now creates
  `<module>:approval.decide` and gives it to the clients the add-on names, and to no other
  client. An add-on may name only confidential sign-in clients of its own. A scope created by
  hand is adopted ([#989](https://github.com/Fidonis/papaia/issues/989)).
- **`addon check` and `addon install` name manifest keys the core does not read.** It is a
  warning; until now such a key was ignored without a word
  ([#989](https://github.com/Fidonis/papaia/issues/989)).
- **An add-on that starts before the one whose network it joins gets that network.** Two
  add-ons that dock onto each other, such as papaia Studio and Flow, have no order that serves
  both, so after `restore` or a start that created the networks anew one ran without the
  other's network. `start` and a scoped `restore` now recreate the services that lack an
  offered network once it exists, and only those, and `doctor addon_compat` names a running
  service that still lacks one, with the command that repairs it (`docs/offered-networks.md`,
  [#990](https://github.com/Fidonis/papaia/issues/990)).
- **`restore` does not replace chat or model gateway data over a later erasure.** The core start
  gate applies the journals `core-chat` and `model-gateway` again only together with Keycloak's
  database. A restore of `librechat-mongodb` or `litellm-postgresql` without that database is
  now refused, before anything is touched, while the store's journal records an erasure after
  the restore point, or cannot be read; add Keycloak's database to `--only`, or restore the
  whole point. Chat and gateway data that go back together with Keycloak's database are not
  written when that database is not. Without the profile `lifecycle` nothing applies these
  erasures again: such a selection is refused with the database as well, and a restore of a
  whole point warns ([#641](https://github.com/Fidonis/papaia/issues/641)).
- **A distributed restore sets the core start gate back.** When it replaces Keycloak's
  database, the state of `papaia-lifecycle` is set back before the platform opens, and a
  `start` makes up what a cut off restore left. Distributed restore points do not record what
  the erasure journal held, so the time decides: of the journal on Keycloak's node, every
  deleted account and removed group and every change since the day before the point was taken
  is applied again, and everyone is signed out. Accounts whose password or directly assigned
  role changed in that time are deactivated; `restore` says so before the confirmation.
  The gate also resets the chat sessions and applies the erasures and key revocations of the
  chat and model gateway journals again, where `papaia-replay` can run these jobs. A restore of
  the gateway data without Keycloak's database now deletes the revoked model keys again. The
  node's checkout has to be of this release. A distributed restore still opens unencrypted
  restore points only, while a distributed `backup` encrypts what it writes: this takes effect
  for points without encryption ([#641](https://github.com/Fidonis/papaia/issues/641)).
- **Audit rows of a source that started over are no longer lost.** `papaia-audit`
  acknowledged every `source_seq` it already held without comparing the event. A repeat is
  now the same event only; another event under a taken number is refused with
  `audit.source_seq_conflict`, stays in the sender's outbox and is reported by `doctor siem`.
  `papaia-ctl audit continue` starts a new numbering of the source in the store. A removed
  event cannot be compared: a repeat of one is told by its age
  ([#988](https://github.com/Fidonis/papaia/issues/988)).
- **A Keycloak node other than the controller gets what `papaia-lifecycle` mounts.** Its
  erasure journal folder is created on that node, and the certificates of `papaia-lifecycle` and
  `papaia-replay` travel with the node's bundle. Known limit: the files belong to the account
  of the node, while the services run as `UID`/`GID` of the installation. Where the two differ,
  the services cannot read the private ones.
- **`doctor state_epoch` no longer warns about the replay a restore causes.** It asked for
  `recover-snapshot` after every restore that made the start gate replay
  ([#641](https://github.com/Fidonis/papaia/issues/641)).
- **A distributed installation gets the networks of the profile `rag`.** The override that
  holds them was written but not part of the node bundles, so no node applied it. The
  services of the profile still reach peers on the controller only (`docs/distributed.md`,
  [#868](https://github.com/Fidonis/papaia/issues/868)).
- **The Flow console can be paired with the preference store.** `papaia-ctl pairing approve
  --client=flow-console --audience=papaia-prefs --effects=rw` was refused, so the language and
  appearance a person chose in the frame of the console were never stored. It is a write pairing
  and is approved like any other; the bill of materials of 1.16.0 lists it
  ([#933](https://github.com/Fidonis/papaia/issues/933)).
- **New personal collections record the model that made their vectors.** They recorded the alias
  `papaia-embed`; after a change of `PAPAIA_DEFAULT_EMBED_MODEL` to a model with the same vector
  size, vectors of two models would have ended up in one collection unnoticed. The search server
  now gets the name of the model behind the alias. Collections that record `papaia-embed` keep
  it, and so does an installation that raised only the route of `papaia-embed` to `personal`.
  A recorded model has to stay in the gateway. An overlay entry for `papaia-embed` with only
  `model_info`, as the documentation of 1.15.0 showed, needs its `litellm_params`
  ([#984](https://github.com/Fidonis/papaia/issues/984)).
- **Input checks for role lists and model names.** `required_roles` of a knowledge map entry is
  a list of role names: one name written as text counts as that role, and the render reports
  every other value and keeps the entry restricted (`docs/knowledge-map.md`). A model need
  cannot name `all-proxy-models`, `all-team-models` or `no-default-models`, which LiteLLM
  reserves; an add-on with such a need does not start and holds no module key.
- **The first `addon start` of an add-on with service accounts succeeds.** The key folder of
  each declared account, which a service may mount, was made by the realm sync, which runs
  after the containers are started, so the first start failed and a second one succeeded.
  `addon start`, `addon upgrade`, `addon rollback` and a restore that starts add-ons now
  create a missing folder, empty, before the containers; the sync puts the key in
  ([#995](https://github.com/Fidonis/papaia/issues/995)).
- **`doctor model_gateway_content` checks agentgateway too.** With LiteLLM off it said the
  model gateway was not part of the installation; it now holds the rendered configuration of
  agentgateway to what `render` writes about logs and the request log.
- **`papaia-ctl` works on the host after an upgrade in the management panel.** The panel's
  container built the runtime environment on its own Python in the place of the host's, and
  every command on the host but `setup`, `upgrade` and `rollback` stopped with "The runtime
  environment of papaia-ctl is refused", `restore`, `status`, `doctor` and `backup` included.
  In a container the three commands now build in `tools/.runtime-container/` and leave
  `tools/.runtime` alone. Where a container left the host without a usable environment, also
  by an upgrade that 1.15.0 began, the next command on the host builds it again; an unsafe or
  changed environment is refused as before. Two builds at the same time wait for each other
  (README, "Prerequisites"). The way back that a failed upgrade prints names the step that
  builds the environment of the earlier release, which refused its `restore` without it.
- `doctor`, `upgrade` and `rollback` no longer warn that `PAPAIA_DEFAULT_MODEL` names no model
  when only the overlay of `ai/litellm/config.yaml` defines that model.
- **A backup archives the audit database last.** It was archived before the database of the
  workplace and before every add-on. Rows delivered in between were missing in the restored
  store, and papaia-audit refused the source for that gap from then on. Now the store holds
  every row a source had delivered when it was archived, also in the restore point of an
  upgrade and across the nodes of a distributed installation. A source that delivered during
  the backup still has to be continued after a restore, and nothing is lost: `restore` ends
  with that hint, `papaia-ctl doctor siem` names the sources, and `papaia-ctl audit continue`
  stores their rows (`docs/audit.md`, "A source that started over").
- **An add-on starts after a profile or an exit of the core was switched off** in an installation
  with `PAPAIA_SUBNET_POOL`. Docker keeps the networks of what was switched off, for example
  after `setup --no-rag`, the step before the add-on `qdrant` is installed, or after `setup
  --enable-litellm=false`. The next new network got the block of one of them: Docker refused it
  with "Pool overlaps with other one on this address space", and `start` ended with exit 4. A new
  network now gets a block that no Docker network holds, also when it was assigned such a block
  before: the next `start` or `addon start` helps. The blocks of existing networks do not change,
  and `papaia-ctl doctor network` names the leftover network (`docs/network.md`, "Address range
  of the networks").
- **`papaia-ctl restore` of a point older than an add-on starts again** in an installation with
  `PAPAIA_SUBNET_POOL`. The network of an add-on installed after the point was taken stayed on
  the host, and once all data was restored, `start` took it for one of another stack and ended
  with exit 2. `restore` now removes the networks of the add-ons the point does not hold, as
  `rollback` does. One that a container still uses stays; it is named with the commands that
  remove it.

- **The account `admin` of a new installation can grant a delegation and open its account
  page.** Granting one in papaia Flow ended with "The sign-in service did not confirm the
  sign-in", the assistant failed the same way, and the account page of the sign-in service
  showed "Something went wrong": the imported account had no `default-roles-papaia`, which
  every account created later gets, and so neither `offline_access` nor the rights to that
  page. The realm file now names the role for `admin`. An existing installation needs one
  step, see the upgrade notes.
- **The rest of the musl fix for CVE-2026-107891.** The own images papaia-audit, papaia-memory
  and papaia-websearch take musl and musl-utils 1.2.6-r5 on both platforms, which also fix
  OVE-20261229-0001. The 1.2.6-r3 of their base has only the first part of the fix.
- **The web search of the chat reads the pages it finds again.** The chat asked Firecrawl for
  its API v1, which the shipped Firecrawl 2.x does not serve: each page ended with HTTP 404, and
  the answer rested on the titles and short texts of the hits alone. `librechat.yaml` now names
  API v2 and no longer sets `parsePDF`, which v2 refuses; PDF files are still read. With
  the shipped Firecrawl and no Firecrawl settings in your overlay, an existing installation
  needs no step beyond the upgrade: `FIRECRAWL_VERSION` in `ai/librechat/.env` has no effect
  any more, and the line can stay. The other cases are in the upgrade notes.

### Known issue: a full distributed restore reports success although the start after it failed

In a distributed installation, a full `papaia-ctl restore` ends with `RESULT ok` and exit code 0
even if the `start` it runs after the data restore failed, for example because a service or an
add-on did not start or the role sync failed. The errors are in the output, but not in the last
line, the exit code or the recorded event. Read the output, run `papaia-ctl start` again and
check with `papaia-ctl doctor` ([#1057](https://github.com/Fidonis/papaia/issues/1057)).
Fixed in 1.16.1.

### Known issue: a rollback to 1.15.0 or earlier ends with exit 3 after deletions

From 1.16.0 on the workplace and the company memory keep erasure journals of their own, which an
earlier release does not know. When something was deleted there since the upgrade,
`papaia-ctl rollback` restores the data, then ends with exit 3 and `erasure probe failed`, and
asks for another restore. Do not follow that. What was deleted there since the upgrade is back.
If the upgrade had not finished, `papaia-ctl upgrade --release-lock -y` ends the write lock; if
it had, there is none. Then run `papaia-ctl doctor` and delete again what must stay deleted.
`rollback` now says this before it asks for confirmation (`docs/de/wiederherstellung.md`,
"Löschprobe nach einem Rückweg"). On an installation that was restored from a backup before,
`rollback` also leaves volumes of the add-ons it named as deleted for good: look for them with
`docker volume ls` afterwards and remove them by name
([#1076](https://github.com/Fidonis/papaia/issues/1076)). The volumes: fixed in 1.16.1.

### Known issue: a backup of 1.15.0 or earlier can leave a gap in the audit store

A restore point made by 1.15.0 or earlier while the installation ran can lack audit rows that
a source had delivered and no longer holds; the restore point an upgrade from such a release
makes is one of them. After its restore, papaia-audit refuses that source with
`audit.source_seq_gap`. `papaia-ctl doctor siem` does not name the source, and there is no
command yet that continues it; its rows wait in its outbox until a later release brings one.
Make a new backup after the upgrade. Fixed in 1.16.1.

### Known issue: the manager cannot manage the accounts of services

The manager still cannot manage the accounts that services own in the connection registry
(papaia-connect): the function needs a later release (Fidonis/papaia#1067,
Fidonis/papaia-manager#372). The source credentials of the ingester stay in its `secrets.yaml`.
Fixed in 1.16.1.

### Known issue: doctor of 1.15.0 asks for `recover-snapshot` after a rollback

With the profile `lifecycle` on, `papaia-ctl doctor` of 1.15.0 warns under `state_epoch` after a
rollback or a restore that a returned snapshot is not finished: it takes the start gate's own
replay for one. The warning can be ignored. Do not run `papaia-ctl recover-snapshot`
unless a snapshot of the VM or of a volume really came back: with papaia Flow 0.1.0 it fails and
Flow stays down, and it deletes the rollback key. See `rollback` in the README.

## [1.15.0] - 2026-12-24

Release of suite 1.15.0: the RAG system (profile `rag`) runs on internal networks of its own
with keys of its own and comes with new releases of its modules, an add-on can bring roles,
service accounts and audiences of its own once the operator confirms them (add-on contract
generation 30), and `papaia-ctl` mails the operator when a check fails. papaia-manager 1.13.0,
papaia-me 0.4.0, the workplace papaia-work 0.5.0 and the connection registry papaia-connect
0.2.0 are pinned. Studio, Data, Flow and the assistant (papaia-studio, papaia-data,
papaia-flow, papaia-assist) are still no part of the suite.

### Upgrade notes

- **An add-on exports Keycloak clients of its own only.** A client in
  `integration.keycloak.clients` is named `<module>[-...]` or `mcp-<module>[-...]`, or is the
  client of a platform audience the add-on serves. An add-on of your own with another client
  is refused at its next `addon install` or `upgrade`, and the client sync leaves that client
  out; rename it before the upgrade. From an installed add-on with a name of its own, or
  from an attached catalog, the sync also leaves a client out unless its export sets
  `fullScopeAllowed: false` and brings no service account, authorization services, token
  exchange, authentication flow overrides or further mappers and scopes. The add-ons of the
  platform meet the rules.
- **An add-on with names of its own is installed only after a confirmation.** Roles, service
  accounts and audiences the platform register does not list, and add-ons of attached
  catalogs, are shown and confirmed at `addon install`, `upgrade` and `rollback`
  (`--accept-names=<hash>`, never `-y`); such an add-on declares `addon_api` 30. An installed
  add-on with such a name keeps running; its next `install` or `upgrade` asks for the
  confirmation and refuses a name that is not formed from its module name
  (`<module>-<role>`, `svc-<module>-<purpose>`, `mcp-<module>[-<surface>]`), and an
  add-on with a name of its own that serves a platform audience such as `mcp-wiki`. Such an
  add-on keeps the files it is read from (manifest, Compose file and what these name)
  outside its data directories, includes, extends and builds from within itself, and has no
  link into a data directory or out of the add-on. No add-on is named `papaia-connect`,
  `papaia-manager`, `papaia-me`, `papaia-rag` or `papaia-work`, or declares a name the
  register gives these modules of the core.
  `Fidonis/papaia-addons` attached as a catalog counts as the platform catalog only by its
  default branch, a branch or a tag, not by a commit hash. See `docs/addon-names.md`.
- **An embedding model added in LiteLLM's Admin UI no longer serves the RAG system.** The
  search server and the ingester embed with module keys that hold the embedding routes of the
  gateway configuration only, no longer with the gateway's master key. A collection that
  embeds with any other model is no longer searched or filled; its vectors stay as they are.
  `papaia-ctl doctor rag` now fails and names such models and their collections, and from
  1.15 on `papaia-ctl upgrade` stops before it changes anything when the upgrade itself would
  take away the embedding route of a collection's model, or when the state before it is not
  known; a model that had no route before is a warning only. The upgrade from 1.14 runs
  the checks of 1.14 and only shows the note. Before it, give an overlay entry that serves
  embeddings under a name of its own `model_info.mode: embedding`. A model of the Admin UI on
  a server outside the stack goes into `$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`
  after the upgrade, under the same name with `model_info.mode: embedding` and declared in
  `PAPAIA_MODEL_TRUSTED_ENDPOINTS` (`https`, or `http` at a private address of the LAN; single
  host only), since 1.14 refuses such an entry; then run `papaia-ctl start` and
  `papaia-ctl doctor rag`. See `docs/rag.md`, "Embedding models at the upgrade", for an
  example ([#915](https://github.com/Fidonis/papaia/issues/915)).
- **A model server in the LAN without TLS can be declared with `http://`.**
  `PAPAIA_MODEL_TRUSTED_ENDPOINTS` takes `http://address[:port]` for an IP address in
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`; a name, any other address and
  link-local addresses stay refused for `http`. A route to such a host receives at most
  `internal` (the render lowers a higher class and says so), `papaia-ctl start` warns on every
  run and `papaia-ctl doctor model_endpoints` reports `warn` while it exists. `papaia-egress`
  forwards one plain-HTTP request per connection to exactly these hosts and ports, never
  through a corporate proxy: list the address in `PAPAIA_EGRESS_NO_PROXY` where one is set.
  See `docs/model-gateway.md`, "An inference host of your own", and ADR 0031, amendment 3
  ([#916](https://github.com/Fidonis/papaia/issues/916)).
- **New chats of a model spec start with web search and file search.** Every model spec of the
  rendered `librechat.yaml` (own specs in the overlay, specs of add-ons) now preselects both,
  unless the spec sets `webSearch` or `fileSearch` itself. Web search is preselected only while
  the `librechat-websearch` profile is on, and not by default in security profile `kritis`,
  since the queries a model builds from a chat leave the installation. To switch the
  preselection off, run `papaia-ctl settings set chat.default_tools none` (or `fileSearch` for
  file search only), then `papaia-ctl start`. Users can still tick or untick a tool in a chat.
  The shipped `librechat.yaml` has no model specs: without specs of your own or of an add-on
  nothing changes. From this release on, `start` recreates LibreChat whenever its rendered
  `librechat.yaml` changed ([#904](https://github.com/Fidonis/papaia/issues/904)).
- **Export and erasure of one person do not reach personal collections.** With
  qdrant-mcp-rbac 0.7.0 a person can keep documents of their own in the search server.
  `papaia-ctl person export` and `person erase` do not include them, and deleting the account
  does not remove them. The person exports and deletes the documents in the search server, or
  an administrator of the search server with global manage does it by the account's `sub`
  ([person requests](docs/person-requests.md),
  [#866](https://github.com/Fidonis/papaia/issues/866)).
- **The RAG ingester reaches its sources through `papaia-egress` only.** Qdrant, the search
  server, its bridge and the ingester are on an internal network without a route out of the
  host, and this also applies to the sources that exist. A source at a private address of the
  LAN is refused until that address is opened for `papaia-rag` in
  `$PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml`; `papaia-ctl doctor rag` names
  the sources the ingester cannot reach. See `docs/rag.md`, "The ingester's way out".
- **Fallback rules with `"*"` or a provider prefix now count towards the data class of a
  route.** Requests that passed before can then be refused (403 `class_exceeded`); check such
  rules before the upgrade (`docs/model-gateway.md`, "Data class of a route").
- **`papaia-ctl addon uninstall` keeps the module name held** for its source and removes the
  clients and service accounts of the module from the realm; `papaia-ctl addon forget <name>`
  releases the name. Without a terminal the realm roles of the module stay unless
  `--delete-roles` is given.
- **A model server declared with `http://` must not redirect.** `papaia-egress` does not pass
  on a redirect of such a host; the call fails with 502 (`redirect_refused`). `api_base` has to
  name the final address of the server.
- **The state database of the RAG ingester moves forward only.** qdrant-ingest 1.4.0 moves it
  from schema version 2 to 6, and a 1.1 build refuses a database written by 1.4. The restore
  point of `papaia-ctl upgrade` holds the volume `qdrant-ingest-state` and `rollback` puts it
  back; with `--no-backup`, back that volume up before the upgrade. No document is embedded
  again.
- **The search server skips ACL entries with further fields.** qdrant-mcp-rbac 0.7.0 skips an
  entry of the ACL collection as malformed when it has a field other than `role`, `collection`,
  `access` and `doc_policy`; 0.5.3 ignored such fields. A skipped entry grants nothing: check
  entries written by other tools before the upgrade.
- **`papaia-ctl upgrade` does not confirm pairings.** The bill of materials of 1.15.0 adds
  `papaia-me -> mcp-qdrant` (r, w, d; documents of a person's own), `flow-engine -> mcp-qdrant`
  (r) and `flow-engine -> papaia-manager-api` (w). After the upgrade,
  `papaia-ctl pairing list` shows them and
  `papaia-ctl pairing confirm --approve-pairings=<sha256>` records them. While
  `approvals.four_eyes` is on, a pairing that writes then waits for `papaia-ctl pairing approve`
  by a second host account.
- **The model gateway refuses requests and settings that choose their own route.** Check your own
  clients and model settings before the upgrade; the note `core.gateway-routing-fields` of
  `changes/1.15.0.yaml` names the fields.
- `upgrade` shows the notes of `changes/1.15.0.yaml` and asks you to
  acknowledge them.

### Security

- The model gateway refuses requests and settings that choose their own route: a request of any
  key but the master key whose body names a routing field is refused (400
  `routing_field_refused`), and the render refuses model parameters that name another model,
  `auto_router/` models and `router_settings.default_litellm_params`
  ([#937](https://github.com/Fidonis/papaia/pull/937)).
- The services of the profile `rag` no longer reach the internet directly: Qdrant, the search
  server, its bridge and the ingester are on an internal network, the ingester goes through
  `papaia-egress` with an allow list rendered from its job catalog, and the text extractors
  share an internal network with their two callers only ([#861](https://github.com/Fidonis/papaia/issues/861)).
- The search server and the ingester call the model gateway with module keys of their own that
  hold the embedding and rerank routes only; `setup` no longer copies the gateway's master key
  into their settings.
- papaia-audit takes busybox, busybox-binsh and ssl_client 1.37.0-r35 (CVE-2026-124747) and
  krb5-libs 1.22.5-r0 on both platforms, and its image no longer holds the files of the package
  versions it replaced ([#807](https://github.com/Fidonis/papaia/issues/807)). The exceptions
  for the arm64 image are gone. `work-web` of the workplace carries the same busybox.

### Release

- `VERSION` is `1.15.0`. The own images papaia-audit, papaia-chat-relay, papaia-docker-gate,
  papaia-egress, papaia-lifecycle, papaia-people and papaia-replay are built reproducibly with
  `tools/build-images build` for linux/amd64 and linux/arm64 and pinned as
  `<name>:1.15.0@sha256:<digest>`; the tag run publishes them to `ghcr.io/fidonis/` and signs them.
- The signed bill of materials `compat/suite-1.15.0.yaml` lists every image of the delivery, and
  each digest is signed with the release key in `ghcr.io/fidonis/papaia-signatures`, so `start` and
  `upgrade` check every image without `--insecure-images`.
- Suite 1.15.0 serves the add-on contract window 1..30. It names papaia-manager
  `>=1.13.0,<1.14.0`, papaia-me `>=0.4.0,<0.5.0`, papaia-work `>=0.5.0,<0.6.0`, papaia-connect
  `>=0.2.0,<0.3.0`, paperless and the Qdrant add-ons qdrant and qdrant-connect `>=3.0.0,<4.0.0`,
  and espocrm `>=0.1.0,<0.2.0`. `compat/suite-kit.yaml` describes the same suite.
- The published images papaia-manager 1.13.0, papaia-me 0.4.0, papaia-work-bff and
  papaia-work-web 0.5.0, papaia-connect 0.2.0, qdrant-mcp-rbac 0.7.0 and qdrant-ingest 1.4.0 are
  pinned by digest. The manager, Me and the workplace vendor papaia-kit 0.4.0, the core and
  papaia-connect 0.5.0.
- Third-party images: LiteLLM 1.114.2, Firecrawl 2.11.987 and its MCP server 3.47.0, Qdrant 1.20.4,
  Apache Tika 4.3.0, the rebuilt `postgres:16.16-trixie` for the database of the model gateway,
  and new docling-serve 1.40.0 (profile `rag-docling`).
- The bill of materials also keeps the images that installed add-ons still run while the core is
  upgraded first, among them `postgres:16.16` (papaia-data 0.1.0) and `prom/prometheus:v3.16.0`
  (papaia-flow 0.1.0).
- Every pin resolves: `tools/check-image-pins check --mode=release` passes, and
  `compat/release-day-images.yaml` is empty.

### Added

- **RAG system** (profile `rag`): search results reranked through the model gateway; optional
  layout extraction with docling (`papaia-ctl setup --rag-docling`); the wiring of the ingester
  to the connection registry (profile `connect`, see the known issue on the accounts of
  services) and the ingester as the MCP server `mcp-qdrant-ingest` in the chat; documents of a
  person's own with qdrant-mcp-rbac 0.7.0 and papaia-me 0.4.0; the checks `doctor rag` and
  `doctor rag_encryption`.
- **Names of add-ons** (ADR 0049): confirmation of the roles, service accounts and audiences an
  add-on brings (`--accept-names`), attached catalogs kept as state of the installation, and
  `papaia-ctl addon forget` ([#901](https://github.com/Fidonis/papaia/issues/901),
  [#902](https://github.com/Fidonis/papaia/issues/902)).
- **For add-ons**: health checks (`checks:`), the signed revocation list in a service
  (`revocations:`), the persons of a module (`module_members`, `papaia-ctl addon members`), an
  audit network of its own (`networks.audit`), a volume with the erasure journal that a clean
  restore keeps, and `addon upgrade` lists the install notes a new version adds.
- `papaia-ctl checks` runs the checks of the core and of the add-ons and mails the operator
  about failing ones; `checks timer enable` sets up the timer
  ([#617](https://github.com/Fidonis/papaia/issues/617), `docs/alerting.md`).
- `papaia-ctl overlay drift` reports how far overlay and Compose override files are from the
  standard, `overlay archive` moves such a file away, and `doctor` and `upgrade` show the drift
  ([#647](https://github.com/Fidonis/papaia/issues/647)).
- An inference host of the operator's own as a production model route
  (`PAPAIA_MODEL_TRUSTED_ENDPOINTS`, `docs/model-gateway.md`).
- `papaia-ctl person export` and `person erase` reach the workplace.
- In a distributed installation the audit rows of the other nodes reach papaia-audit
  (`papaia-ctl audit deliver`), and `doctor` names the warning checks of each node
  ([#777](https://github.com/Fidonis/papaia/issues/777)).
- A warning when an add-on reports that the erasure journal at the backup target ends too early
  ([#802](https://github.com/Fidonis/papaia/issues/802)).

### Changed

- `start` ends with status 4 when the core runs and only an add-on did not start; `upgrade`
  takes it as a warning and finishes ([#823](https://github.com/Fidonis/papaia/issues/823)).
- `start` stops before it starts anything when a service cannot read its keys and names the
  command (`sudo tools/papaia-ctl pki renew`) ([#752](https://github.com/Fidonis/papaia/issues/752)).
- `pairing approve` with fewer effects than recorded narrows a pairing without a revocation
  ([#742](https://github.com/Fidonis/papaia/issues/742)).
- The chat names the ingester `mcp-qdrant-ingest` from the platform catalog; its former entry
  `QdrantIngest` is gone.
- Every override `papaia-ctl` writes starts with a line that marks it as generated.
- `realm sync` refuses a personal area that shares its audience with service tools.

### Fixed

- A `restore` of Keycloak's database sets the start gate back, so accounts deleted after the
  restore point are deleted again ([#641](https://github.com/Fidonis/papaia/issues/641), on one host).
- Distributed installations: module keys on the node of LiteLLM
  ([#785](https://github.com/Fidonis/papaia/issues/785)), `doctor` reads the files on the
  controller ([#755](https://github.com/Fidonis/papaia/issues/755)), LibreChat content of add-ons
  reaches the node of LibreChat ([#368](https://github.com/Fidonis/papaia/issues/368)) and the
  manual client import is named ([#382](https://github.com/Fidonis/papaia/issues/382)).
- `addon uninstall` removes the add-on networks core services were attached to
  ([#768](https://github.com/Fidonis/papaia/issues/768),
  [#822](https://github.com/Fidonis/papaia/issues/822)); `addon upgrade` and `rollback` set up the
  egress network of the new version ([#801](https://github.com/Fidonis/papaia/issues/801)).
- `status` no longer reports add-on services with a Compose profile as missing
  ([#873](https://github.com/Fidonis/papaia/issues/873)).
- The workplace no longer answers 502 after its backend was recreated
  ([#786](https://github.com/Fidonis/papaia/issues/786)).
- A later `setup` keeps the stored backup target
  ([#787](https://github.com/Fidonis/papaia/issues/787)); the ingester can write its volumes
  when the operator's UID is not 1000 ([#788](https://github.com/Fidonis/papaia/issues/788)).
- `breakglass` reaches Keycloak without a host port
  ([#805](https://github.com/Fidonis/papaia/issues/805)); add-on commands from the management
  panel run on the panel's Python ([#810](https://github.com/Fidonis/papaia/issues/810)).
- The proxy hosts go to the installation's own proxy manager only
  ([#421](https://github.com/Fidonis/papaia/issues/421)); a busy port of the native LocalAI on a
  Mac is reported ([#420](https://github.com/Fidonis/papaia/issues/420)).
- papaia-audit reads a replaced setting file again
  ([#819](https://github.com/Fidonis/papaia/issues/819)).

### Known issue: an erasure in the workplace is not journaled

The workplace keeps no erasure journal yet, so an erasure there is not applied again after a
restore; the proof says `not journaled`. Erase the person again after such a restore
([#521](https://github.com/Fidonis/papaia/issues/521)).

### Known issue: not every restore sets the start gate back

`restore --only=...` that replaces chat or model gateway data without Keycloak's database, and a
restore in a distributed installation, do not change the state of the start gate. Run
`papaia-ctl person verify-erasures` after such a restore
([#641](https://github.com/Fidonis/papaia/issues/641)).

### Known issue: distributed installations are not tested on two machines

The causes of failed runs that are known are fixed (see "Fixed"), but the fixes were tested
with simulated nodes only, not on two machines. On a node whose account has other numeric ids
than the operator on the controller, the services of the profiles `lifecycle` and `people` and
a chat relay placed there probably cannot read their private files.

### Known issue: the manager image ships a Compose plugin with known advisories

papaia-manager 1.13.0 contains docker-compose 5.8.1 with seven HIGH findings
(CVE-2026-78661 and CVE-2026-97044 in `golang.org/x/net`; CVE-2026-97044, -97048, -97049,
-97050 and -97053 in the Go standard library). No Compose release fixes them yet; they are
accepted until 2027-01-06 (`security/exceptions.yaml`).

### Known issue: the manager cannot manage the accounts of services

The manager cannot yet manage the accounts that services own in the connection registry
(papaia-connect): the pairing `papaia-manager` -> `papaia-connect` comes with a later release.
The source credentials of the ingester stay in its `secrets.yaml`.

### Known issues of 1.14.0 that stay

The add-ons papaia Flow 0.1.0 and MediaWiki have not changed, so what 1.14.0 says about them
still applies. An add-on that does not start no longer stops an upgrade.

## [1.14.0] - 2026-12-17

Release of suite 1.14.0: the EspoCRM and Paperless add-ons get roles of their own (add-on
contract generation 24), an installation with one administrator approves its own write
pairings, confirmed pairings and module certificates take effect without extra steps, and a
person sees their own operations. papaia-manager 1.12.1, papaia-me 0.3.0 and the workplace
papaia-work 0.4.0 move to papaia-kit 0.4.0, the core to its patch release 0.4.1, and the add-on espocrm joins
the suite. Studio, Data, Flow and the assistant are still no part of it.

### Upgrade notes

- **Do not upgrade a distributed installation to this release**; see the known issue below.
- **`approvals.four_eyes` now decides every approval, and it is `off` by default (ADR 0047).**
  Up to 1.13.0 write pairings, chat opt-ins of add-ons with write tools, data class ceilings,
  admissions of the Paperless gate and the decisions of papaia-audit (person queries, deletion
  locks, the recertification of one's own row, requests about a person without an account)
  always needed a second person. From 1.14.0 the person who asks may approve alone while the
  setting is off; each such approval is audited as `selbstfreigabe`. To keep two persons, run
  `papaia-ctl settings set approvals.four_eyes on` before or right after the upgrade. Profile
  `kritis` keeps it on (#812, #813).
- Only the upgrade from 1.13.0 was tested.
- 1.13.1 will bring the fixes to the line 1.13 by 14 January 2027.
- With this release the 1.12 line gets no more security fixes, and there is no 1.12.1. `SECURITY.md`
  promises to announce the end of a line six months ahead; for 1.12 that did not happen. An
  installation of 1.12.x gets security fixes only with the upgrade to a newer line.
- **Paperless keeps its documents in the directory of its version unless `MEDIA_DIRECTORY`,
  `EXPORT_DIRECTORY` and `CONSUME_DIRECTORY` are set.** `papaia-ctl addon upgrade paperless
  --path=DIR` refuses with exit status 2 until the folders are in a fixed place, and prints the
  steps:

  ```sh
  papaia-ctl addon stop paperless
  sudo install -d -m 755 <PAPAIA_WORKSPACE_DIR>/addon-data/paperless
  sudo mv -T <old folder> <PAPAIA_WORKSPACE_DIR>/addon-data/paperless/media
  # the same for export and consume, then set the three variables to the absolute paths in
  # $PAPAIA_CONFIG_DIR/addons/paperless/.env
  papaia-ctl addon start paperless
  ```

  Take a new backup and repeat the upgrade. If Paperless was already upgraded with these defaults,
  the older documents are still in the directory of the version before: do not delete it.
  `papaia-ctl doctor` (`addon_data`) names the folder (README, "Data in the directory of a version",
  [#778](https://github.com/Fidonis/papaia/issues/778)).
- **Write pairings follow the four-eyes setting.** While `approvals.four_eyes` is off (the
  default; never in profile `kritis`), the host account that asks for a write pairing approves it
  itself, recorded as `selbstfreigabe`. A second person stays required for audiences of data class
  `confidential` and above. To keep the second person for every write pairing, run
  `papaia-ctl settings set approvals.four_eyes on` (ADR 0042).
- Until the first start or sync after the upgrade, `papaia-ctl realm sync --check` reports one
  deviation per admin role in `papaia-admin` and one per client that gets the `person_id` mapper.
  The sync of the first start settles both. From then on an admin role taken out of `papaia-admin`
  by hand in Keycloak stays out.
- An add-on serves only audiences of its own. Give an add-on of your own that names an audience of
  the core, of another module or of a tool server of the add-on catalog one of its own before the
  upgrade, or deactivate it: `addon install` and `addon start` refuse it, and the platform catalog
  is not rendered while it is active.
- The add-ons paperless, paperless-connect and espocrm of papaia-addons 1.7.0 need core 1.14.0:
  upgrade the core first, then the add-ons.
- The root `.env` gets `PAPAIA_COOKIE_DOMAIN`, the domain the manager, Mein Bereich and the
  workplace share for language, appearance and sidebar. Setup derives it; nothing has to be set.
- Upgraded papaia-flow, papaia-assist or papaia-data with an earlier core? Their containers may
  still run the images of the previous version. `papaia-ctl addon upgrade <name>
  --path=<registered directory> --dry-run` lists `Image in the .env: KEY: old -> new`; without
  `--dry-run` the command moves them and recreates the containers, and `addon rollback` cannot
  undo this. These three modules are not part of suite 1.14.0: `addon upgrade` refuses their new
  digests unless `--accept-unlisted-images` is given (see below).
- The warning `KEY in <path>/.env is not a value the installed version shipped, so it stays` means
  that the containers run the image you set. If nobody set it on purpose, remove the line and run
  `papaia-ctl addon start <name>`.
- Upgraded an add-on with an earlier core, and started neither it nor the core with `papaia-ctl`
  since? Run `papaia-ctl keycloak-role-sync` once: that upgrade did not bring the clients, roles and
  scopes of the new version into the realm.
- After moving the data folder of an add-on, take a new backup. An older restore point puts the data
  back at the old path. With `restore --only`, the add-on then does not see that data, because its
  `.env` still names the new path; `restore` warns about it before it asks.
- **Restore without the `lifecycle` profile (the default).** What was deleted in an add-on itself
  since the restore point can be back afterwards, in papaia-flow for example a run or notifications.
  Delete it there again, then confirm with `papaia-ctl erasure-journal accept-loss --module=<name>
  --confirm`; `papaia-ctl doctor` warns until then. After `rollback` and `restore --restart-clean`
  this is always so, because they delete the add-on's own copy with the other volumes. papaia-data
  and papaia-studio cannot apply their own copy yet: with them it is so after every restore.
  Erasures of persons are not affected: `papaia-ctl person erase` refuses without the journal
  folder. No delegation is valid after a restore, so a revoked one does not come back either.
- To avoid this, switch the profile on before you rely on restores: add `lifecycle` to
  `COMPOSE_PROFILES`, then run `papaia-ctl start`.
- If the backup target holds journal entries of the add-on and the profile is off, the add-on stays
  down and the message names these steps: add `lifecycle` to `COMPOSE_PROFILES`, run `papaia-ctl
  start`, then `papaia-ctl addon start <name>`.
- papaia-flow 0.1.0 keeps running with 1.14.0 (`--accept-unlisted-images=papaia-flow` at the core
  upgrade). `papaia-ctl addon upgrade papaia-flow --path=<dir> --accept-unlisted-images` moves it
  to 0.2.0; without the option the new digests are refused before any change
  ([#814](https://github.com/Fidonis/papaia/issues/814)).
- **papaia-data, papaia-flow, papaia-assist and papaia-studio are not part of suite 1.14.0
  either.** `upgrade` stops at its first check, before any change, while one of them is active;
  `--accept-unlisted-images=<name>` accepts the images of one named module for an upgrade that
  starts from 1.13.0 or newer.
- The vector database of the chat's file search moves to pgvector 1.0.0 (PostgreSQL 15 as
  before). It opens the existing database as it is: no re-index, no `ALTER EXTENSION`, and the
  same documents are found. The extension of an existing database keeps its version `0.8.7`,
  so the image of the release before can open it again. Do not run
  `ALTER EXTENSION vector UPDATE` by hand as long as that way back may be needed: after it,
  only a restore point leads back.
- A rollback from 1.14.0 to 1.13.0 needs steps by hand. Read `docs/de/wiederherstellung.md`,
  "Rückweg von 1.14.0 auf 1.13.0", before the upgrade and keep a copy (see the known issues
  below). With the profile `lifecycle` on (it is off by default), switch it off before the
  upgrade and on again once a rollback is out of the question. Otherwise a rollback deactivates
  every account whose password ever changed, that ever lost a role assigned directly or that was
  ever deactivated, often all administrators. Never switch the profile between the upgrade and a
  rollback.
- If somebody uploaded a file for the file search in the chat, replace `LITELLM_MASTER_KEY`
  after the upgrade (see Security below; the steps are in the security advisory
  [GHSA-5m6g-c2fr-4v95](https://github.com/Fidonis/papaia/security/advisories/GHSA-5m6g-c2fr-4v95)).
  Files uploaded for the file search in a conversation before have to be
  uploaded again; files kept as knowledge in the chat's builder are found as before.
- The first `start` takes read access to every `.env` file and to the folder `infra/keycloak`
  from group and others (see Security below). Whoever gave a group this access on purpose, for
  example for a backup program, loses it then, and an ACL does not help. Run such a program as
  root or as the account that owns the files.
- The keys of the local CA and of Keycloak's TLS move from `certs/` to `keys/` on the first
  render (see Security below); the CA and the certificates stay the same. An override or
  overlay that names `certs/local-ca.key`, `certs/keycloak.key` or
  `/opt/keycloak/conf/certs/keycloak.key` has to name the new place. The add-on MediaWiki
  loses the certificate of the local CA on its https port (see the known issue below).
- Add-on contract generation 24 is new; the window is 1..24. An add-on that declares one of the
  roles `espocrm-user`, `espocrm-admin`, `paperless-user` or `paperless-admin` states
  `requires.addon_api: [24]`.

### Security

- The file search of the chat works through the model gateway now. Up to 1.13.0 its RAG API
  called an address outside the installation instead, and sent text of the uploaded file and
  the key of the gateway there ([GHSA-5m6g-c2fr-4v95](https://github.com/Fidonis/papaia/security/advisories/GHSA-5m6g-c2fr-4v95)).
- The RAG API checks the token of the chat and keeps the files per person. Before, it answered
  every call from the internal network `papaia-net` ([GHSA-8vfh-qmqx-4cqj](https://github.com/Fidonis/papaia/security/advisories/GHSA-8vfh-qmqx-4cqj)).
- Only its owner can read an `.env` file that `papaia-ctl` writes (mode 600), in
  `PAPAIA_CONFIG_DIR` and in the checkouts. Release 1.13.0 gave these files mode 644, earlier
  releases the mode of the shell's umask: on a host with further accounts that can reach the
  folders, those accounts could read the passwords and keys in them. The first `start` narrows
  the existing files. It also closes the folder `infra/keycloak`, whose realm import holds
  client secrets and has to stay readable for Keycloak. After `sudo tools/papaia-ctl start` the
  files stay with the account that owns the configuration ([GHSA-cc5r-rgjx-hvg5](https://github.com/Fidonis/papaia/security/advisories/GHSA-cc5r-rgjx-hvg5)).
- `certs/`, which many services of the core and of the add-ons mount read-only, holds
  certificates only. Up to 1.13.0 it also held the keys of the local CA and of Keycloak's TLS.
  They are in `keys/` (mode 700) now: the key of the CA is mounted into no container,
  Keycloak's key into Keycloak alone. `doctor` fails its check `certs` while a private key is
  in `certs/` ([GHSA-hpwc-rm76-xh7c](https://github.com/Fidonis/papaia/security/advisories/GHSA-hpwc-rm76-xh7c)).
- jina-reranker-api 0.1.4 (profile `rag`, search result reranking) takes starlette 1.10.0, which
  fixes CVE-2026-48818 and CVE-2026-54283, and the fixed Debian 13 packages libzstd1, glibc,
  openssl and shadow; its base image is pinned by digest. No change to its API or configuration.

### Release

- `VERSION` is `1.14.0`. The own images papaia-audit, papaia-chat-relay, papaia-docker-gate,
  papaia-egress, papaia-lifecycle, papaia-people and papaia-replay are built reproducibly with
  `tools/build-images build` for linux/amd64 and linux/arm64 and pinned as
  `<name>:1.14.0@sha256:<digest>`; the tag run publishes them to `ghcr.io/fidonis/` and signs them.
- The signed bill of materials `compat/suite-1.14.0.yaml` lists every image of the delivery, and
  each digest is signed with the release key in `ghcr.io/fidonis/papaia-signatures`, so `start` and
  `upgrade` check every image without `--insecure-images`.
- Suite 1.14.0 serves the add-on contract window 1..24. It names papaia-manager
  `>=1.12.0,<1.13.0`, papaia-me `>=0.3.0,<0.4.0`, papaia-work `>=0.4.0,<0.5.0`, papaia-connect
  `>=0.1.0,<0.2.0`, paperless and the Qdrant add-ons qdrant and qdrant-connect `>=3.0.0,<4.0.0`,
  and espocrm `>=0.1.0,<0.2.0`. `compat/suite-kit.yaml` describes the same suite.
- The published images papaia-manager 1.12.1, papaia-me 0.3.0 and papaia-work-bff and
  papaia-work-web 0.4.0 are pinned by digest; they vendor papaia-kit 0.4.0.
- The bill of materials also keeps the images that installed add-ons still run while the core is
  upgraded first: papaia-paperless-bridge 0.1.0 and paperless-mcp-rbac 0.2.2 (papaia-addons
  1.6.0), `postgres:16.16` (papaia-data 0.1.0) and `prom/prometheus:v3.16.0` (papaia-flow 0.1.0).
- The program of papaia-audit changed (the route of a person's own operations, schema `audit.v1`
  1.5.0), and its image takes krb5-libs 1.22.4-r0. For amd64 it also takes busybox, busybox-binsh
  and ssl_client 1.37.0-r34 (CVE-2026-38754, CVE-2026-38753) and sqlite-libs 3.54.1-r1; Alpine does
  not serve these versions for arm64 yet. For arm64, `security/exceptions.yaml` accepts
  CVE-2026-38754 (busybox, busybox-binsh, ssl_client) and CVE-2026-119586 (sqlite-libs) until
  Alpine serves the fixes there, at the latest until 2026-12-31. The other six own images take
  `passwd` and `login.defs` 1:4.17.5-0+deb13u1 (CVE-2026-150246, #781); their programs are
  unchanged.
- Every pin resolves: `tools/check-image-pins check --mode=release` passes, and
  `compat/release-day-images.yaml` is empty.

### Added

- `papaia-ctl doctor` checks the `.env` files of the core and of the active add-ons and the
  folder `infra/keycloak` (check `env_files`): `fail` for one the group or others may read,
  `warn` for a file another account owns, as a run with sudo before 1.14.0 left them.
- papaia-audit answers `GET /v1/me/operations` to `papaia-me` with the person's own token:
  the person's own changes (the server's `operation` rows for the person with effect
  `write`, `send` or `delete`) of every source, newest first, 1 to 100 per page (default
  50), with time, `catalog_id`, `operation`, `effect`, `result`, `correlation_id` and,
  where present, `object_type` and `data_class` only, never the object's id, values,
  address, source or calling client (docs/audit.md, papaia-kit#103, #717).
- `addon upgrade --accept-unlisted-images` shows the images of the new version whose repositories
  the bill of materials does not list (with `--dry-run` too) and, once the add-on is switched,
  accepts exactly these digests for it in addition to those of the version before, so `addon
  rollback` still passes the image check. The decision is audited (`addon_images_accepted`,
  `"command": "addon-upgrade"`). It does not go with `--insecure-images`
  ([#814](https://github.com/Fidonis/papaia/issues/814)).
- A module may name any model of the model gateway, not only the `papaia-` aliases: every
  `model_name` of the rendered LiteLLM configuration gets a data class and a route, and the class
  guard judges it like an alias. The first start after the upgrade writes one `config_changed`
  audit row per name that gets a route this way. The catalog still lists only the `papaia-`
  names, which every module of the suite can read (#811).
- The kit's naming register 0.4.0 in the core: the tool server client `mcp-espocrm` with its
  exchange scope, and the module roles of EspoCRM and Paperless (#708, #758).

### Changed

- `papaia-ctl` joins me-web or the workplace's backend to the network of an add-on when their
  pairing is confirmed, and takes it out again when the pairing is revoked (#741).
- The module CAs of Mein Bereich follow every certificate run, and a running me-web restarts once
  when they changed (#746).
- An add-on whose tile has no public https address, or that still holds a `CHANGE_ME` value, no
  longer stops the render or the realm sync for the others (#721).
- Third-party images: pgvector 1.0.0, Prometheus 3.17.0, LiteLLM 1.113.4, curl 8.24.0, MongoDB
  8.3.18, the file search API 0.9.2 and Firecrawl 2.11.952 (#761). The databases of the model
  gateway and of the audit store take the rebuilt postgres images with the same PostgreSQL
  version (#762).
- An installation without a name of its own shows "by Fidonis GmbH" under the product name.
- The profile `rag` runs qdrant-mcp-rbac 0.5.3 and qdrant-ingest 1.1.3. Both take the Debian fix for
  CVE-2026-150246; qdrant-ingest also builds its rclone with `golang.org/x/net` 0.64.0
  (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97053). Configuration,
  job catalog and state database are unchanged. The new rclone is not tested with Google Drive
  (#789).
- `doctor state_epoch` names the step that helps in each case. On an installation that never kept an
  erasure journal it reports `skip` (#794).
- `backup.log` and the audit row say `result=partial`, no longer `ok`, when the data was restored
  but the stack or an add-on did not start again (#794).
- `approvals.four_eyes` decides every approval of the host and of papaia-audit (see the upgrade
  notes); papaia-audit reads the setting from `service/approvals.json` and keeps the second
  person while that file is missing or unreadable (#812, #813).
- The core vendors papaia-kit 0.4.1, which accepts any model name of the gateway as a model
  alias (#811).
- papaia-manager 1.12.1: the page "Data subject requests" follows papaia-audit. While
  `approvals.four_eyes` is off, a person named as both the requesting and the confirming person
  can confirm a request alone (#813).
- Qdrant (profile `rag`) no longer sends usage statistics to its vendor:
  `QDRANT__TELEMETRY_DISABLED` is set to `true`.

### Fixed

- Every exchange scope carries the flat `roles` claim, so a tool server can check the module role
  of an exchanged token (#705, #710).
- `render` keeps the mounted file of a secret or config whose content did not change (#706, #707).
- `papaia-ctl doctor` verifies https modules against the platform trust bundle (#709, #731), and
  an add-on that serves with a CA of its own against that CA as well (#780).
- The audit store takes the sources of tool servers from the naming register (#729, #733).
- Tokens of persons carry `person_id`, by which modules recognise the person of an exchanged
  token; clients of service accounts never get it (#748).
- Distributed installations: commands to a node run on a Python with PyYAML only (#750, #773), the
  one-shot Keycloak steps run as the node's own account (#751, #774), the realm's signing keys are
  fetched with the trust of the public address (#753, #775), and the chat's public address and the
  sign-in secrets of Mein Bereich and the workplace reach Keycloak's node (#754, #772, #756, #776).
- `papaia-ctl doctor` checks the platform's cookies where the edge uses the installation's own edge
  CA (#766, #775).
- An add-on upgrade no longer leaves documents behind. A folder mounted by a relative path
  (`./data/media`) is in the directory of the version; the upgrade registers another directory, so
  the new version started without the data, and deleting the old directory deleted it. `addon
  upgrade`, and `addon install --path` for an installed add-on, refuse now before anything changes,
  name each folder and its variable, and print the steps to a fixed place. The plan and `doctor`
  name files an earlier upgrade left behind, and `addon rollback` and `addon uninstall` name the
  files they leave (#778, #782).
- A backup says when it cannot reach a data folder of an add-on. papaia-manager sees only the
  workspace, the configuration and the backup directory, and a folder elsewhere was left out without
  a word. The result stays `ok`; the folder is named in the output, in the manifest and the
  catalogue (`missing_dirs`), and by `doctor` (#778, #782).
- `addon upgrade` and `addon rollback` take `--test-trust-anchor=FILE` on a pre-release core. Their
  check that the bill of materials lists the Paperless gate always used the pinned release key, so
  an upgrade of Paperless could not be tested on a release candidate. The option does not go with
  `--insecure-images`. A release core still refuses it before it reads anything else (ADR 0030,
  amendment 5, #779, #783).
- `papaia-ctl addon upgrade` now moves the image references in the add-on's `.env`. It left them at
  the old version, so the upgrade reported success while the containers of papaia-flow,
  papaia-assist and papaia-data kept running the old images. A value that still is what the
  installed version shipped follows the new version. A value you set yourself stays, with a warning
  that names it. `addon rollback` restores the old values, and the plan and `--dry-run` list every
  change (#784, #790).
- `addon upgrade`, `addon rollback` and `addon install` keep the file mode of the add-on's `.env`; a
  new file gets `0600` (#790).
- `addon upgrade` and `addon rollback` connect a running add-on to the running core, as `addon
  start` does: networks, proxy hosts, and the realm's clients, roles, scopes and public keys.
  Before, the realm kept what the old version declared until the next `addon start` or `papaia-ctl
  start` (#800).
- After `restore`, `rollback` or `addon rollback --restore-data` without the `lifecycle` profile, an
  add-on that needs the erasure journal at the backup target, such as papaia-flow, did not start
  again. It starts now. If its version can, it applies its own copy of the journal; otherwise
  `papaia-ctl` warns that what was deleted in the add-on itself since the restore point may be back.
  A step that 1.13.0 left due is settled the same way (#791, #794).
- `papaia-ctl doctor` no longer reports `no network path to neighbour` for the services on the front
  network of Paperless (`librechat`, `papaia-work-bff`, `me-web`, `papaia-audit`). A service that is
  missing there is still a failure (#793, #796).
- `papaia-ctl restore` creates the missing data folder of an installed add-on and restores it with
  its owner and mode. It skipped the folder, so after the loss of the host the documents of
  Paperless stayed in the backup. A folder that cannot be created is named and counts as failed
  (#797, #799).
- Distributed installations with Keycloak on another node than the controller: people can
  sign in to Mein Bereich and to the workplace. The role sync runs on Keycloak's node and
  skipped their two clients, because only the controller had the secrets; they now travel in
  that node's bundle, in the same file as the secrets of the other clients. The next `start`
  sets them in the realm. A single host is not affected
  ([#756](https://github.com/Fidonis/papaia/issues/756)).
- Administrators can use Paperless right after the add-on starts for the first time. The
  realm sync wrote the name list of the Paperless gate before it put the new role
  `paperless-admin` into `papaia-admin`, so the gate answered `paperless_unknown_user` until
  the next sync. It now compares the list again after a run that changed the realm.
- Persons can delete files of the file search in the chat. LibreChat 0.8.9 refused it,
  because it deletes such a file only with two settings, `retainedFileCleanup` and
  `vectorOwnershipTrackingStart` under `fileConfig` in `librechat.yaml`, which now ship. The
  upgrade takes them over, also in an installation whose overlay has its own `fileConfig`.
  They cover files uploaded from 16 December 2026 on; LibreChat still refuses older ones.
- The workplace appears in Mein Bereich: persons change its settings there, and under "Meine
  Daten" they export and delete their own conversations, analyses and mailboxes. The module
  list of Mein Bereich named add-ons only, so the export left out the workplace and still
  called itself complete, and "Einstellungen" in the workplace led to a page that does not
  exist. The next `setup`, `start` or `upgrade` lists it. A person request of the operator
  (`papaia-ctl person export` and `person erase`) still does not cover the workplace
  ([#521](https://github.com/Fidonis/papaia/issues/521)).
- Distributed installations with Keycloak and LibreChat on different nodes: the realm sync
  set the chat's client to the address of the shipped example file on every `start`, so the
  chat's sign-in failed with "Invalid parameter: redirect_uri", and under `kritis` the sync
  refused that address. It uses the chat's public address now. A single host is not affected
  ([#754](https://github.com/Fidonis/papaia/issues/754)).
- A module key of the model gateway that was revoked stays revoked after a restore. The
  restored database and the restored `.env` agreed on the old key, so it was valid again and
  back in use. Every `start` now deletes the keys the erasure journal `model-gateway` names
  as revoked and gives the modules new ones (profile `lifecycle`; docs/model-gateway.md).
  The documentation now also names what a restore brings back and nobody replays: changed
  passwords, removed roles, revoked pairings and replaced secrets
  (docs/de/wiederherstellung.md).
- `papaia-ctl restore --restart-clean` and a restore after the loss of the host (profile
  `lifecycle`) no longer deactivate every account whose password or role ever changed, only
  those with a change after the restore point. The backup records the state of the
  erasure journal for that, so it works with restore points of 1.14.0 and newer.
- Pre-release cores only: `addon install --accept-unlisted-images --test-trust-anchor=FILE` and
  the core `upgrade` with both options record the accepted images under that anchor, as the image
  check before them read the bill of materials. The step failed with "signature: verification
  failed" and left the add-on registered with its images not accepted
  ([#765](https://github.com/Fidonis/papaia/issues/765)).

### Known issue: the core does not yet erase or export a person's data in the workplace

papaia-work 0.4.0 can keep an erasure journal, erase a person and export everything of a
person, but the core binds the journal's key and folders and calls the erasure of a person
only in a later release. Until then the workplace in the papaia stack runs without the
journal, and `papaia-ctl person erase` and `person export` do not cover it
([#521](https://github.com/Fidonis/papaia/issues/521)).

### Known issue: a restore brings back persons erased after the restore point

`papaia-ctl restore` brings back the accounts and the chat as they were at the restore point. The
core does not apply later erasures to them again; the note of 1.13.0 that a restore does so was
wrong. After every restore, run `papaia-ctl person erase` again for every person erased since
the restore point; your list of erasure proofs (the saved output of `papaia-ctl person run`)
names them. With the profile `lifecycle`, `papaia-ctl person verify-erasures` runs at the end of
a restore and keeps the start gate closed while a deleted account is back; it does not look into
the chat. Add-ons with an erasure journal apply it before they start and are not affected
([#641](https://github.com/Fidonis/papaia/issues/641)).

### Known issue: distributed installations are not tested on two machines

**Do not upgrade a distributed installation to this release.** Since 1.12.0 its start failed at
the first command to a node, and with the identity provider on another node than the controller
at the steps after it. This release fixes the causes that are known (see "Fixed"), but the fixes
were tested with simulated nodes only, not on two machines. Two gaps are known:

- On a node whose account has other numeric ids than the operator on the controller, the services
  of the profiles `lifecycle` and `people`, and the chat relay of a LibreChat placed there,
  probably cannot read their private files.
- The audit rows a node writes stay in the outbox of that node and do not reach the audit store
  ([#777](https://github.com/Fidonis/papaia/issues/777)).

Installations on one host are not affected.

### Known issue: Mein Bereich loses papaia Flow 0.1.0 when the core renders

papaia-flow 0.1.0 serves its part of Mein Bereich with a certificate of its own CA and writes
that CA to `personal-settings/module-ca/` when it starts. The core's next render removes the
file, for example `papaia-ctl render` or `papaia-ctl addon start` of another add-on. Then Mein
Bereich does not reach Flow's settings, and `papaia-ctl doctor` reports `modules` as `fail` with
`flow-api:8444: TLS fails`. A full `papaia-ctl start` brings the file back. papaia-flow 0.2.0
serves Mein Bereich without a CA of its own, but core 1.14.0 refuses the upgrade to it (see
below).

### Known issue: no delegation can be granted to papaia Flow 0.1.0

With papaia-flow 0.1.0 running next to the core, nobody can grant the delegation a flow needs to
act for a person: Keycloak does not know the public key of `flow-engine`. papaia Flow 0.2.0
fixes this; `papaia-ctl addon upgrade papaia-flow --path=<dir> --accept-unlisted-images`
moves to it (see the upgrade notes).

### Known issue: papaia Flow 0.1.0 does not start after `recover-snapshot` and then blocks the upgrade

`papaia-ctl recover-snapshot` ends with exit status 3 while papaia-flow 0.1.0 is installed:
`flow-lifecycle erasure-replay: failed (trigger)`. papaia-flow 0.1.0 knows the triggers
`restore` and `rollback` only, not `recover-snapshot`, which the core passes since 1.13.0. Flow
stays stopped with the step open, and `papaia-ctl doctor state_epoch` reports the step as open. On
core 1.14.0, `papaia-ctl addon upgrade papaia-flow --path=<dir> --accept-unlisted-images`
moves Flow to 0.2.0, which starts again; `papaia-ctl recover-snapshot` run once more is meant to
complete the open step (it passed with Flow 0.2.0 after `papaia-ctl addon start`).

On 1.13.0, do not upgrade the core while this step is open. The final start of the upgrade runs
the step again, Flow does not start, and the upgrade stops with the write lock on, so the
platform only reads. Neither `papaia-ctl upgrade --version=1.14.0` nor `upgrade --resume`
continues it; the way out is back to 1.13.0 with `papaia-ctl rollback -y` ([#823](https://github.com/Fidonis/papaia/issues/823)),
after which Flow 0.1.0 runs again and the step is open again.

Before the upgrade, take Flow out of the start with `papaia-ctl addon remove papaia-flow`; its
settings and data stay, and its running containers go on until they are stopped.
The removal also takes out Flow's proxy hosts and edge certificate and its entries in the realm:
its roles in the composite roles and token scopes, its audience scopes and the service account
`svc-flow-notify`. Its clients stay.
After the upgrade, register Flow again with
`papaia-ctl addon install papaia-flow --path=<dir> --accept-unlisted-images`, which does not start
it, then move it to 0.2.0 and run `papaia-ctl recover-snapshot` as above. Moving it to 0.2.0 sets
up its entries in the realm again.

### Known issue: notifications of papaia Flow need the account `flow-directory`

papaia Flow reads no list of persons from the core until the operator creates the account
`flow-directory`; until then its notifications reach nobody. The release notes of papaia Flow
0.2.0 describe the account.

### Known issue: some add-ons do not start after a rollback to 1.13.0

This concerns the profile `lifecycle` off (the default) at the time of the upgrade.

- Accounts deactivated since the upgrade are active again. `docs/de/wiederherstellung.md`,
  "Rückweg von 1.14.0 auf 1.13.0", says what to write down before the rollback and how to find them
  after it.
- papaia-flow, papaia-data and papaia-studio refuse to start, also after every `restore` on
  1.13.0: the step `erasure-replay` finds no erasure journal at the backup target. Add `lifecycle`
  to `COMPOSE_PROFILES`, then run `papaia-ctl start --no-addons` and
  `papaia-ctl addon start <name>`. Runs and notifications that persons deleted in papaia-flow since
  the upgrade are back and have to be deleted again.

### Known issue: a rollback to 1.13.0 deactivates accounts

With the profile `lifecycle` (off by default), `papaia-ctl rollback` from 1.14.0 to 1.13.0 runs
the code of 1.13.0. It starts with an empty volume and applies the whole erasure journal of the
accounts again. Every account whose password ever changed, that ever lost a role assigned
directly or that was ever deactivated is deactivated afterwards, administrators and the
break-glass account included, however old the entry. No data is lost. Switch the profile off
before the upgrade. Where it has to stay on, list the active accounts before the upgrade and
release them after the rollback with the administrator of Keycloak's `master` realm, which is
never affected: `docs/de/wiederherstellung.md`, "Konten nach dem Rückweg freigeben".

### Known issue: the add-on MediaWiki uses a self-signed certificate on its https port

The add-on MediaWiki issues the certificate of its https port from the key of the local CA,
which it read from `certs/`. That key is in `keys/` now, out of the add-on's reach. At its
first start after the upgrade the add-on replaces a certificate of the local CA with a
self-signed one, and a new installation, a changed host name and the renewal 30 days before
the end get a self-signed one too. Browsers warn about it, and the chat refuses the wiki's
MCP server at that address. This concerns a wiki addressed as `localhost`,
`host.docker.internal` or by an IP address: for other host names no client accepted a
certificate of the local CA before either (its name constraints). A reverse proxy with its
own certificate in front of the wiki, on its plain-http port 80 in the add-on network, is
not affected and is the way until a release of the add-on takes its certificate from the
core.

### Known issue: the workplace can keep its previous light or dark setting

After an upgrade from 1.13.0, the workplace can keep its previous light or dark setting even
when a person changes it in Mein Bereich: the cookies of 1.13.0, one per application, stay in
the browser next to the new shared one. Switch it once in the workplace itself; from then on
both applications follow the same setting. A new installation is not affected.

### Known issue: the `breakglass` commands do not reach Keycloak without a host port

`papaia-ctl breakglass create`, `rotate` and `status` end with `Keycloak not reachable:
TimeoutError` when Keycloak publishes no port on the host, as in a standard installation. The
emergency account can then be neither created nor rotated nor shown. `create` and `status` were
measured; `rotate` connects in the same way. 1.13.0 is affected as well. A fix will follow
([#805](https://github.com/Fidonis/papaia/issues/805)).

### Known issue: with `PAPAIA_SUBNET_POOL`, `start` refuses after `addon uninstall`

Only installations with `PAPAIA_SUBNET_POOL` set are affected; it is empty by default.
`papaia-ctl addon uninstall` leaves a network of the add-on in place while a core service is
attached to it, and no later step removes it ([#768](https://github.com/Fidonis/papaia/issues/768)).
The next `papaia-ctl start` then refuses before any container starts, because the network lies
in the pool but no longer belongs to the installation. Detach the containers that
`docker network inspect <network>` lists with `docker network disconnect <network> <container>`,
remove the network with `docker network rm <network>`, then run `papaia-ctl start`. 1.13.0 is
affected as well. A fix will follow ([#822](https://github.com/Fidonis/papaia/issues/822)).

### Known issue: the core does not set up events for papaia Flow 0.1.0

The core makes the signing secret and the receiver's address for events such as `document.added`
of Paperless when the receiving add-on declares `events.receive`. papaia Flow 0.1.0 does not:
there both are entered by hand as before, and under `PAPAIA_SECURITY_PROFILE=kritis` no event
arrives, because its receiver has no certificate. papaia Flow 0.2.0 will declare it for both
security profiles.

### Known issue: paperless-mcp-rbac 0.3.1 ships a library with an advisory without a fix

paperless-mcp-rbac 0.3.1 still ships python-jose 3.5.0, for which a critical advisory has no
fixed version yet (see the known issue of 1.13.0); replacing the library is tracked in
[Fidonis/paperless-mcp-rbac#38](https://github.com/Fidonis/paperless-mcp-rbac/issues/38).

### Known issue: the manager image ships a Compose plugin with known advisories

The image of papaia-manager 1.12.1 still contains the Docker Compose plugin 5.8.1 (see the known
issue of 1.13.0). Its `golang.org/x/net` and Go standard library have known advisories; the fixes
exist upstream but not in the published plugin 5.8.1. The manager uses the plugin only to drive
the core's Compose project through the core's Docker gate.

### Known issue: the manager's card of an add-on's checks stays empty

papaia-manager 1.12.1 shows the results of the checks an add-on declares, which a core writes to
`platform/checks.json`. Core 1.14.0 writes no such file yet, so the card does not appear.

## [1.13.0] - 2026-12-14

Release of suite 1.13.0: upgrades walk through the change manifests of the core and the
add-ons, Nginx Proxy Manager can run on more than one node of a distributed installation,
add-ons get optional docking and event signing secrets (add-on contract generations 22 and
23), and `papaia-ctl addon start` connects a started add-on to the running core.
papaia-manager 1.11.0 and the workplace papaia-work 0.3.0 move with it, and the workplace
reads and writes language and appearance at `prefs`. Studio, Data, Flow and the assistant are
still no part of the suite.

### Upgrade notes

- **The walk-through of change manifests and `upgrade --accept-unlisted-images=ADDON` start
  with the upgrade from 1.13.0.** Stage 0 of `upgrade` runs the code of the installed release,
  so the upgrade from 1.12.x to 1.13.0 asks no questions and accepts no unlisted images; both
  act in every upgrade that starts from 1.13.0 or newer (README, `upgrade`, "Change
  manifests"). The manifests of this release, `changes/1.12.0.yaml` and `changes/1.13.0.yaml`,
  are the first ones.
- **papaia-data, papaia-flow and papaia-assist are not part of suite 1.13.0 either**, and
  neither is papaia-studio: `upgrade` checks the images of every active add-on against the
  bill of materials of 1.13.0 before it changes anything, so with one of them active it stops
  at that check and changes nothing. Keep such a host on 1.11.x or 1.12.x until these modules
  release on papaia-kit 0.3.x; an upgrade that starts from 1.13.0 can accept the images of one
  named module with `--accept-unlisted-images=<name>`. Pairings confirmed under 1.11.x and
  1.12.x stay in `security/pairings.yaml`.
- `papaia-ctl upgrade` does not confirm pairings. The bill of materials of 1.13.0 lists
  `papaia-work -> papaia-prefs` with `r` and `w`, because the workplace now writes language and
  appearance at `prefs`. An installation that confirmed the pair with `r` under 1.12.0 keeps
  it: `papaia-ctl pairing list` shows it as `[confirmed with r]` and prints the
  `pairing revoke` and `pairing approve --effects=rw` that give it the listed effects, and a
  second host account approves the write. Until then the forms of the workplace's footer and
  account menu answer `WORK-MCP-003` and store nothing; reading works as before.
- With a distributed installation that has the `dmz-edge` role and the profile `lifecycle`, the
  link now carries the start gate's check from the proxy to the node with Keycloak on port
  8081, and `papaia-ctl topology firewall` lists `papaia-startgate-check:8081` in the row from
  the edge to the internal zone. Open that port when the firewall was written by hand from
  1.12.0; the maintenance page of the known issue of 1.12.0 is gone with it.
- `papaia-ctl addon start` now connects the started add-on to the running core on a single
  host: it recreates the core services the add-on attaches (the workplace, the proxy and the
  like) with the core's overrides, provisions the add-on's proxy hosts and runs the realm sync.
  Before, that took the next `papaia-ctl start`. A step that fails is a warning that names the
  command that completes it.
- `papaia-ctl start` and `addon start` keep an add-on down whose `.env` still holds `CHANGE_ME`
  or `REPLACE_WITH_...` values (exit 2, the message names the keys); the core still comes up.
- The render of `librechat.yaml` stops with an error when a model spec of the overlay lists an
  MCP server that `mcpServers` does not define. Check an overlay that renames or drops an MCP
  server before the upgrade.
- LocalAI keeps its prompt cache in memory only (`LOCALAI_PROMPT_CACHE_DISK=false`, in the
  container and in the native runtime), and the six shipped chat models bound it to 2 GiB of
  host RAM each (`cache_ram:2048`, `ctx_checkpoints:4`). The first start of 1.13.0 removes the
  `prompt-cache` directory that LocalAI 5.2 of release 1.12.0 filled in the `localai-data`
  volume (or in `data/` of a native LocalAI on a Mac). An overlay raises the limit with
  `options: ["cache_ram:8192"]`.
- Firecrawl's `playwright-service` and `nuq-postgres` move to newer builds that carry the tag
  `sha-<commit>` (Node 22 and Playwright 1.65.0; PostgreSQL 17.12, still major 17, so an
  existing data directory keeps working). The `nuq.sql` of the new `nuq-postgres` runs when the
  queue database is first created: an installation keeps the jobs of its existing database.
  The two tag exceptions of `compat/image-exceptions.yaml` are gone.
- With `AUTH_PROVIDER=external_oidc` the realm sync writes the Paperless gate's name list from
  the operator file `security/paperless-gate-users.yaml` (format `papaia.paperless-gate-users/1`).
  A `users.json` kept by hand under 1.12.x is taken over into that file once, while it does not
  exist; a list that cannot be read completely is refused before any write. `papaia-ctl doctor
  paperless_gate` checks the list. The command `papaia-ctl paperless-gate list|approve|revoke`
  admits service accounts at the gate with a second person (read only), and an account of an
  installed `mcp-paperless` audience now gets the scope `profile`.
- The host audit journal `audit/papaia-ctl.jsonl` declares its own format,
  `papaia.host-journal/1` (`tools/schemas/host-journal.v1.schema.json`), instead of claiming
  `papaia.audit/1`. Only `format` changes in each row; the journal is still never delivered to
  `papaia-audit`, and readers keep taking the lines of earlier cores.
- Rendered files get a mode that no longer depends on the umask of the calling shell: the
  login theme, the LocalAI models and the realm import are readable and searchable for
  everyone, and `.env` files written by papaia-ctl are 644 also under `umask 077`. The new
  check `papaia-ctl doctor rendered_files` fails for a file a container cannot read;
  `papaia-ctl start` renders it again and repairs it.
- The manager mounts the erasure journal folder read-only: `render` writes
  `overrides/docker-compose.manager-erasure-journal.override.yml` while the profiles
  `lifecycle` and `manager` are on, so `doctor erasure_journal` no longer fails on an
  installation with the manager. The rebuilt `papaia-lifecycle` creates the empty journal of an
  add-on that is installed from the manager.
- `papaia-ctl restore`, `rollback` and `recover-snapshot` with the profile `lifecycle` end with
  `papaia-ctl person verify-erasures`. With findings it holds the start gate closed
  (`doctor startgate` fails with `CORE-STARTGATE-ERASURE-HOLD`) until a clean run or
  `--ack --reason=TEXT` lifts the hold (docs/person-requests.md).
- The LiteLLM UI builds its sign-in callback from `LITELLM_PUBLIC_URL`
  (`PROXY_BASE_URL`): with an https address the UI's cookies are marked `Secure`. An
  installation picks the value up with its next `start`.
- Add-on contract generations 22 (`networks.join_addons[].optional`) and 23 (`events.send` and
  `events.receive`) are new; the window is 1..23. An add-on that needs one of them states
  `requires.addon_api` accordingly, and an older core refuses the key.

### Release

- `VERSION` is `1.13.0`. The own images papaia-audit, papaia-chat-relay,
  papaia-docker-gate, papaia-egress, papaia-lifecycle, papaia-people and papaia-replay are
  built reproducibly with `tools/build-images build` for linux/amd64 and linux/arm64 and
  pinned as `<name>:1.13.0@sha256:<digest>`; the tag run publishes them to
  `ghcr.io/fidonis/` and signs them.
- The signed bill of materials `compat/suite-1.13.0.yaml` lists every image of the
  delivery, and each digest is signed with the release key in
  `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade` check every image without
  `--insecure-images`. It names papaia-work as a module with its images papaia-work-bff
  and papaia-work-web, papaia-addons 1.6.0, qdrant-mcp-rbac 0.5.2 and
  paperless-mcp-rbac 0.2.2, and the pairings, with `papaia-work -> papaia-prefs` now `r` and
  `w`.
- Suite 1.13.0 serves the add-on contract window 1..23. It names papaia-manager
  `>=1.11.0,<1.12.0`, papaia-me `>=0.2.1,<0.3.0`, papaia-work `>=0.3.0,<0.4.0`,
  papaia-connect `>=0.1.0,<0.2.0`, and paperless and the Qdrant add-ons qdrant and
  qdrant-connect `>=3.0.0,<4.0.0`. `compat/suite-kit.yaml` describes the same suite; every
  module of it still vendors papaia-kit 0.3.1.
- papaia-studio, papaia-data, papaia-flow and papaia-assist are no part of suite 1.13.0:
  they vendor kit 0.1.0, and kit 0.3.0 changes how kit UI renders, so the kit's suite
  check refuses them next to the modules on kit 0.3.1. The matrix keeps them as components;
  neither row of core 1.13.0 names them, so `papaia-ctl addon check` judges an installed one
  by the add-on contract alone and notes that the matrix lists no version of it.
- papaia-manager 1.11.0 is pinned by its published digest: the add-on page shows the last
  results of an add-on's checks, the Modules page lists the workplace as part of the core and
  the modules the suite leaves out, and switching a module on provisions its host names on
  every Nginx Proxy Manager node. The workplace runs papaia-work 0.3.0 from its published
  images papaia-work-bff and papaia-work-web: language, appearance and time zone come from
  `prefs`, the pages sit in the kit's column, and work-bff answers `/metrics` for `doctor`.
  The core passes `WORK_PREFS_URL` (`http://prefs:8080`) to `papaia-work-bff`. papaia-me 0.2.1
  stays.
- Only the program of papaia-lifecycle changed since 1.12.0 (`journal-create`,
  `startgate-hold`); the other six own images differ by the version, and the Debian and Alpine
  fixes of 1.12.0 stay.
- Every pin resolves: `tools/check-image-pins check --mode=release` passes, and
  `compat/release-day-images.yaml` is empty.

### Known issue: the core does not yet erase or export a person's data in the workplace

papaia-work 0.3.0 can keep an erasure journal, erase a person and export everything of a
person, but the core binds the journal's key and folders and calls the erasure of a person
only in a later release. Until then the workplace in the papaia stack runs without the
journal, and `papaia-ctl person erase` and `person export` do not cover it
([#521](https://github.com/Fidonis/papaia/issues/521)).

### Known issue: under `kritis` no event reaches papaia Flow

The receiver `flow-link-in` of papaia Flow has no certificate under
`PAPAIA_SECURITY_PROFILE=kritis`, so the core provisions no event delivery to it and
`papaia-ctl events list --check` warns. Event signing secrets between add-ons work under the
other profiles.

### Known issue: a restore brings back persons erased after the restore point

A restore brings back the accounts and the chat as they were at the restore point, and the
core does not apply later erasures to them again. After every restore, erase each person
again who was erased since the restore point (`papaia-ctl person erase`); your list of
erasure proofs (the saved output of `papaia-ctl person run`) names them.
`papaia-ctl person verify-erasures`, which `restore` runs at its end with the `lifecycle`
profile, reports accounts that are back, but it does not look into the chat. Add-ons with an
erasure journal apply it themselves before they start.

### Known issue: the manager's card of an add-on's checks stays empty

papaia-manager 1.11.0 shows the results of the checks an add-on declares (add-on API 24),
which a core writes to `platform/checks.json`. Core 1.13.0 serves the contract window 1..23
and writes no such file, so the card does not appear.

### Known issue: paperless-mcp-rbac 0.2.2 ships a library with an advisory without a fix

paperless-mcp-rbac 0.2.2 ships python-jose 3.5.0, for which a critical advisory has no
fixed version yet; replacing the library is tracked in
[Fidonis/paperless-mcp-rbac#38](https://github.com/Fidonis/paperless-mcp-rbac/issues/38).

### Known issue: the manager image ships a Compose plugin with an advisory without a fix

The image of papaia-manager 1.11.0 contains the Docker Compose plugin 5.8.1, which is built
with the Go module `golang.org/x/net` 0.60.0; a high-severity advisory is fixed in 0.62.0, and
no Compose release with the fixed module is published yet. The manager uses the plugin only to
drive the core's Compose project through the core's Docker gate. A later manager release takes
the fixed plugin once Docker publishes it.

### Fixed from the known issues of 1.12.0

- The start gate shows no maintenance page behind a proxy on another node any more: the link
  carries `papaia-startgate-check` from such a proxy (#585).
- A rule of `qdrant-mcp-rbac` takes effect through the workplace for the roles a pairing
  names: `papaia-ctl pairing approve --roles=a,b` lets the realm roles of a person into the
  token exchanged for the audience (ADR 0040, #649).
- With the core's RAG, the pairing `papaia-work -> mcp-qdrant` is active: the realm sync
  counts the tool server of `rag` as serving the audience (#666).

### Changes of the 1.13.0 milestone merged into this release

- feat(upgrade): guided upgrades. A release ships `changes/<x.y.z>.yaml`
  (`papaia.change-manifest/1`); stage 0 of `upgrade` lists what a release needs beyond its
  migrations, asks for the answers before restore point R0 and records them in
  `changes/answers.json`, `--answers=FILE` answers without a terminal, required actions keep a
  run awaiting its operator, and `doctor upgrade_changes` fails while an action is open and
  warns for known gaps (ADR 0039, #646).
- feat(upgrade): `upgrade --accept-unlisted-images=ADDON` accepts the unlisted images of one
  named add-on after restore point R0, recorded in `trust/accepted-images.json` and audited
  (#669).
- feat(topology): `placement.nginx` takes a list of nodes, so Nginx Proxy Manager can run on
  more than one node; every public host name is served by exactly one proxy, `topology.ingress`
  moves a core host name, and `start` and `npm-provision` run once per proxy node (#585).
- feat(addons): add-on contract generation 22: `networks.join_addons[].optional` docks an
  add-on onto the network a module offers only while that module is installed and active
  (#622).
- feat(addons): add-on contract generation 23: `events.send` and `events.receive` let the core
  provision and rotate the signing secret and the receiver's address of event deliveries
  between add-ons; `papaia-ctl events list` and `events rotate` are new (#621).
- feat(addon): `addon start` connects the add-on to the running core: networks, proxy hosts
  and realm (#668).
- feat(person): `person verify-erasures` compares the erasure journals with Keycloak and the
  add-ons and holds the start gate after a restore that brought erased data back (#648).
- feat: `papaia-ctl catalog ceiling request|approve|revoke|list` lowers the data class of a
  catalog entry or one operation, approved by a second host account and audited (#623).
- feat: a pairing names the realm roles of the person that may reach its audience in an
  exchanged token (ADR 0040, #649).
- feat(paperless-gate): service accounts with the audience `mcp-paperless` are admitted at the
  gate by `papaia-ctl paperless-gate`, read only, approved by a second person (#619).
- feat(work): the workplace reads and writes language and appearance at `prefs`
  (`WORK_PREFS_URL`), and `pairing list` and `pairing confirm` name a pair that
  `pairings.yaml` holds with other effects than the bill of materials (#720).
- fix(realm): a register entry may name the modules that may declare it, so the realm sync
  accepts the Paperless roles of `paperless-mcp-rbac` for `paperless` and `paperless-connect`
  once the kit's register names them (#618).
- fix(realm-sync): the tool server of `rag` counts as serving `mcp-qdrant` (#666), and the
  Paperless gate list is kept with an external identity provider (#615).
- fix(edge): add-on services reach the identity provider at the edge and trust the edge CA
  (#581).
- fix(paperless): the gate headers of the Paperless route are set with `proxy_set_header`, so
  the proxy manager's nginx workers no longer abort (#630).
- fix(model-gateway): `doctor model_gateway_classes` and the start warning judge the workplace
  by the class its requests name (#562).
- fix(doctor): core modules the probe cannot ask, `core:connect` and `mcp-firecrawl`, are
  judged by their container (#667, #609).
- fix(lifecycle): the erasure journal folder is mounted read-only in the manager (#632), and
  papaia-lifecycle creates the journal of an add-on installed from the manager.
- fix(ctl): an unreadable configuration is told from a missing setup (#671), rendered files
  get a mode independent of the umask (#636), an add-on with placeholder values stays down
  (#670), `stop --clean-up --addons` removes the add-on networks (#663), and `cluster start`
  removes what a switched-off profile left running on each node (#580).
- fix(setup): the question round reads the module offer with the test trust anchor (#665),
  and `setup` warns on the workspace placeholder (#661).
- fix(addon): `addon upgrade` checks the images of the new version before it switches (#659).
- fix(librechat): a model spec that names an undefined MCP server is refused (#635).
- fix(audit): settle the follow-ups from the audit delivery review (#650), and the host audit
  journal has a format of its own (#633).
- fix(localai): the prompt cache of the shipped chat models is bounded and kept in memory
  (#634).
- fix(images): `build-images`, `scan-images` and `check-image-pins` run without papaia-kit
  (#660), and `playwright-service` and `nuq-postgres` are pinned by their commit tags (#550).
- fix(litellm): the UI sign-in callback is built from the public URL (#738).
- docs: the address pools and the task-source pairings (#662, #664).

## [1.12.0] - 2026-12-13

Release of suite 1.12.0: the workplace papaia-work 0.2.0 joins the suite as a module,
papaia-manager 1.10.0 and papaia-me 0.2.1 move to papaia-kit 0.3.1 with it, and the
add-ons of papaia-addons 1.6.0 come with their images. Studio, Data, Flow and the
assistant are no part of this suite.

### Upgrade notes

- **Back up the volumes yourself before an upgrade from 1.11.x when the installation was
  ever restored or rolled back.** The restore point of an upgrade is still written by the
  installed release. A restore creates the volumes without the Compose label, and the
  backup of 1.11.x then leaves every such volume out, warns "declared volume does not
  exist, skipping" and reports success (#610, fixed in 1.12.0 for every backup it writes).
  A rollback of the upgrade could then not reset the databases. Before the upgrade, run
  `papaia-ctl backup` with the installed release and read its result: where it skips
  volumes that `docker volume ls` lists, save those volumes by other means first.
- **papaia-data, papaia-flow and papaia-assist are not part of suite 1.12.0.** `upgrade`
  checks the images of every active add-on against the bill of materials of 1.12.0 before
  it changes anything, so with one of them active it stops at that check and changes
  nothing. Keep a host with one of them active on 1.11.x until these modules release on
  papaia-kit 0.3.x. Pairings confirmed under 1.11.x stay in `security/pairings.yaml`.
- papaia-ctl now delivers its own audit outbox to `papaia-audit`. Rows an earlier core
  wrote there outside papaia.audit/1 are refused and quarantined unchanged; they do not
  hold the delivery. Only these shapes of 1.11.1 count as such: writer `papaia-ctl/pki`
  with `result: "success"`, writer `papaia-ctl/npm-provision` with the object id
  `certificate <number>` of a certificate, writer `papaia-ctl/support-bundle` with an
  operation on a support bundle without `identity_kind`, `azp` and `catalog_id`, writer
  `papaia-ctl/post-restore` with event `sessions_revoked` on the realm. After the
  upgrade, `papaia-ctl doctor` warns on them (check `audit_outbox`); look at them with
  `papaia-ctl audit quarantine` and archive them with
  `papaia-ctl audit quarantine --source=papaia-ctl --archive` (docs/audit.md).
- The model gateway's outbox may hold refusals its class guard wrote up to 1.11.1 for a
  key without a usable alias, with `sub`, `service_account` and `azp` null, which
  `papaia-audit` refuses and which held every later row of the gateway. After the upgrade
  they are quarantined unchanged without counting toward the circuit breaker, and the
  rows behind them are delivered. Archive them with
  `papaia-ctl audit quarantine --source=litellm --archive` (docs/audit.md).
- Under `PAPAIA_SECURITY_PROFILE=kritis` the workplace is reached over TLS of the platform
  CA: `papaia-work-bff` and `work-web` get server certificates of the platform PKI and
  listen with them, the bundled proxy forwards `WORK_PUBLIC_URL` to `https://work-web:8080`,
  the catalog gives Me the module API at `https://papaia-work-bff:8000`, and Keycloak calls
  the workplace's back-channel logout through the proxy (docs/pki.md). Behind an external
  proxy, forward the workplace's host name to `https://work-web:8080` and check it against
  the platform CA, as `papaia-ctl proxy list` shows it (`tls-platform-ca`). Under
  `standard` the PKI issues the two certificates as well; nothing else changes.
- The workplace names the data class of every model request (`x-papaia-data-class`). The
  new settings `WORK_INPUT_DATA_CLASS` and `WORK_MAIL_DATA_CLASS` default to
  `professional_secret`, so requests go out with the class the gateway assumed for them
  so far: the routes `papaia-chat` and `papaia-structured` still need that class, or the
  operator lowers the two settings to the highest class people put in
  (docs/model-gateway.md, docs/configuration.md).
- `papaia-ctl upgrade` does not confirm pairings. After the upgrade,
  `papaia-ctl pairing list` shows the list of 1.12.0, and
  `papaia-ctl pairing confirm --approve-pairings=<sha256>` records the pairings it adds:
  `papaia-manager -> papaia-prefs` (r, w) for the manager's writes of the language and the
  appearance, and `papaia-work -> mcp-qdrant` and `papaia-work -> mcp-paperless`
  (r, w, d, x) for the tool servers of the Qdrant and Paperless add-ons in the workplace. A
  second host account then approves the write pairings with `papaia-ctl pairing approve`.
- After `papaia-ctl addon install` or `addon start` of the Qdrant add-on, run
  `papaia-ctl start`: only the core's start attaches `papaia-work-bff` to the add-on's
  network and brings the realm up to date, so the workplace offers the add-on's tool server
  from then on.

### Release

- `VERSION` is `1.12.0`. The own images papaia-audit, papaia-chat-relay,
  papaia-docker-gate, papaia-egress, papaia-lifecycle, papaia-people and papaia-replay are
  built reproducibly with `tools/build-images build` for linux/amd64 and linux/arm64 and
  pinned as `<name>:1.12.0@sha256:<digest>`; the tag run publishes them to
  `ghcr.io/fidonis/` and signs them.
- The signed bill of materials `compat/suite-1.12.0.yaml` lists every image of the
  delivery, and each digest is signed with the release key in
  `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade` check every image without
  `--insecure-images`. It names papaia-work as a module with its images papaia-work-bff
  and papaia-work-web, papaia-addons 1.6.0, qdrant-mcp-rbac 0.5.2 and
  paperless-mcp-rbac 0.2.2, and the pairings above.
- Suite 1.12.0 serves the add-on contract window 1..21. It names papaia-manager
  `>=1.10.0,<1.11.0`, papaia-me `>=0.2.1,<0.3.0`, papaia-work `>=0.2.0,<0.3.0`,
  papaia-connect `>=0.1.0,<0.2.0`, and paperless and the Qdrant add-ons qdrant and
  qdrant-connect `>=3.0.0,<4.0.0`. `compat/suite-kit.yaml` describes the same suite.
- papaia-studio, papaia-data, papaia-flow and papaia-assist are no part of suite 1.12.0:
  they vendor kit 0.1.0, and kit 0.3.0 changes how kit UI renders, so the kit's suite
  check refuses them next to the modules on kit 0.3.1. The matrix keeps them as
  components, and core 1.12.0 judges an installed one by the row of suite 1.11.0.
- papaia-manager 1.10.0 and papaia-me 0.2.1 (kit 0.3.1, the fixed glibc and util-linux
  packages) are pinned by their published digests. The workplace runs papaia-work 0.2.0
  from its published images papaia-work-bff and papaia-work-web: every model request names
  its data class, both images serve TLS under kritis, and the conversation sits in the
  kit's side panel. The core passes `WORK_INPUT_DATA_CLASS` and `WORK_MAIL_DATA_CLASS`
  through to `papaia-work-bff`.
- qdrant-mcp-rbac 0.5.2 and qdrant-ingest 1.1.2 replace 0.5.1 and 1.1.1 in the profile `rag`
  (the fixed glibc packages).
- `postgres:17.12-alpine3.24` (`papaia-audit-db`) is re-pinned again: upstream re-published
  the tag after #599, and the pin follows the digest the tag names today.
- The core tools vendor papaia-kit 0.3.1.
- Every pin resolves at its registry: `tools/check-image-pins check --mode=release`
  passes, and `compat/release-day-images.yaml` is empty.

### Known issue: the start gate shows the maintenance page behind a proxy on another node

With the profile `lifecycle` on, every proxy asks `papaia-startgate-check` for every
request, and the check runs on the node with Keycloak. A proxy on another node (the role
`dmz-edge`) does not reach it and shows the maintenance page for every request. A
distributed installation with `dmz-edge` keeps `lifecycle` off until a later release
carries the check to every proxy node.

### Known issue: the workplace passes only its own roles to the tool servers

A token the workplace exchanges for a tool server carries the roles of the workplace's
role scope only: its own roles `work-user` and `work-admin`, the roles that installed
modules show their entries for, and `papaia-confirm`. Roles such as `qdrant-admin` or the
roles of a hand-made access list do not reach the server. A rule of `qdrant-mcp-rbac` takes
effect through the workplace only when it names `work-user` or `work-admin`
([#649](https://github.com/Fidonis/papaia/issues/649)).

### Known issue: with the core's RAG, the workplace does not reach the Qdrant tool server

With the profile `rag` on, the pairing `papaia-work -> mcp-qdrant` stays inactive: the
conflict check counts the core's RAG as the provider of the audience, and the realm sync
does not. Through the workplace, the tool server of the Qdrant add-on 3.0.1 is the one
that works.

### Known issue: the core does not yet erase or export a person's data in the workplace

papaia-work 0.2.0 can keep an erasure journal, erase a person and export everything of a
person, but the core binds the journal's key and folders and calls the erasure of a person
only in a later release. Until then the workplace in the papaia stack runs without the
journal, as 0.1.0 did, and `papaia-ctl person erase` and `person export` do not cover it
([#521](https://github.com/Fidonis/papaia/issues/521)).

### Known issue: paperless-mcp-rbac 0.2.2 ships a library with an advisory without a fix

paperless-mcp-rbac 0.2.2 ships python-jose 3.5.0, for which a critical advisory has no
fixed version yet; replacing the library is tracked in
[Fidonis/paperless-mcp-rbac#38](https://github.com/Fidonis/paperless-mcp-rbac/issues/38).

### Changes of the 1.12.0 milestone merged into this release

- feat(keycloak): `papaia-ctl keycloak-console` opens Keycloak's administration console at
  the edge for a window of at most `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` (default 0, off;
  at most 120) and records it. The edge refuses `/admin` again by itself when the window
  ends, also with papaia-ctl and the manager stopped; opening, closing, refusals and expiry
  are audit rows, and kritis, another identity provider or proxy and a distributed
  installation allow no window (ADR 0038, #629).
- feat(edge): under kritis the core reaches the workplace only over TLS of the platform
  PKI, as Flow, the assistant, Mein Bereich and the connection registry (ADR 0022, #653).
- feat(catalog): the Firecrawl tool server is listed in the platform catalogue while the
  profile `librechat-websearch` runs (#588).
- feat(breakglass): `breakglass create` and `rotate` take `--test-password-file=FILE` on
  pre-release cores only, for unattended tests of a release candidate (#605).
- feat(localai): LocalAI v5.2.0 for the CPU image, the five GPU variants and the native
  macOS runtime, with its add-ons, server-side chats and collections switched off (#601).
- fix(audit): a row `papaia-audit` refuses as invalid no longer holds its source: the model
  gateway and papaia-ctl quarantine it and keep the chain gapless, `audit deliver` and
  `audit quarantine` are new, the manager gets its source certificate, MCP source
  certificates go only to the add-on that serves the audience, and the Docker gate names
  the compose projects of the active add-ons (#644).
- fix(backup): the backup plans volumes without a Compose label, as a restore creates them,
  instead of reporting success without their data (#611).
- fix(backup): `upgrade` stops on an incomplete restore point before anything changes, a
  full backup target is named as such, and `backup` and `upgrade` take
  `--exclude-volume` (#592).
- fix(upgrade): an `external_proxy` installation that crosses 1.10 stops in the preflight
  before the stack is touched, with `--external-proxy-checked` to go on (#591); the
  documentation names the checks the first upgrade to 1.12.0 lacks (#608).
- fix(ctl): papaia-ctl trusts the checkout for git when another account owns it, so
  `upgrade` from the manager or as root no longer reports a missing checkout (#643).
- fix(ctl): `start` removes the containers and the proxy host of a profile that is off,
  and the realm sync disables the chat's client while the chat is off (#589).
- fix(ctl): `addon install` refuses a name other than the manifest's name (#598).
- fix(chat): the chat and the other services that read the identity provider's
  configuration at its edge address reach that address and trust the edge CA (#602).
- fix(catalog): Mein Bereich is listed in the catalog, so framed modules link it in the
  account menu (#652).
- fix(realm-sync): service accounts that declare `papaia-prefs` may read there, and the
  manager gets the platform pairing `papaia-manager -> papaia-prefs` (r) (#593).
- fix(keycloak): `papaia-admin` may read clients for the delegation overview of the
  manager's Modules page (#607).
- fix(model-gateway): `doctor model_gateway_classes` and the start check judge the
  workplace's classes against its routes (#596); the gateway runs as root again, so the
  class guard writes its audit row with LiteLLM 1.112.3 (#590).
- fix(service-account): `service-account rotate` checks the new key with the issuer as
  audience (#594).
- fix(federation): the status sync reaches a directory at a private address once its range
  is opened (#595, #563).
- fix(topology): `topology firewall` names the targets of the SIEM export and the status
  sync (#587).
- fix(egress): a protected name without an answer is tried again after 3 seconds instead
  of 30 (#600).
- fix(images): the Debian-based own images take the fixed glibc (#613), papaia-audit takes
  sqlite-libs 3.54.1-r0 (#604), papaia-audit-db follows the rebuilt postgres
  17.12-alpine3.24 (#599), and the tag exceptions of the Firecrawl images state their
  tagging (#597).
- test: a bill of materials must lie inside its matrix row (#586).
- docs(adr): ADR 0039 proposes guided upgrades with change manifests (#645).
- chore(deps): curlimages/curl 8.23.0 (#574), firecrawl 2.11.900 (#572); CI actions
  setup-uv 10.4.2, cosign-installer 4.1.4, action-semantic-pull-request 6.1.4
  (#569–#571); papaia-kit 0.3.1 in the core tools (#654).

## [1.11.1] - 2026-12-07

Release of suite 1.11.1: a security release of the core 1.11.0, with papaia-manager 1.9.0.
Please upgrade.

### Security

- The chat signs people in through the identity provider only, with the role
  `librechat-user`. LibreChat's own accounts are now off: sign-in with an e-mail address
  and a password, sign-up, and sign-in without a confirmed address. `setup` and `start`
  keep them off, also in an installation set up before, whatever its configuration holds.
  After the upgrade, follow the steps of the advisory GHSA-5hcr-7ww7-j8xx to check the
  chat's accounts.
- Before the upgrade, check that people can sign in to the chat through the identity
  provider: after the upgrade the chat has no other sign-in. Where that sign-in fails (see
  the known issue below), the chat cannot be used after the upgrade until a follow-up
  release corrects the sign-in.

### Release

- `VERSION` is `1.11.1`. The own images papaia-audit, papaia-chat-relay,
  papaia-docker-gate, papaia-egress, papaia-lifecycle, papaia-people and papaia-replay are
  rebuilt reproducibly with `tools/build-images build` for linux/amd64 and linux/arm64 and
  pinned as `<name>:1.11.1@sha256:<digest>`; the tag run publishes them to
  `ghcr.io/fidonis/` and signs them.
- The signed bill of materials `compat/suite-1.11.1.yaml` lists every image of the
  delivery, and each digest is signed with the release key in
  `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade` check every image without
  `--insecure-images`. Apart from the core and its own images it names the same components
  as suite 1.11.0.
- The suite matrix is unchanged: core 1.11.1 belongs to the row of suite 1.11.0 and
  accepts the same manager, module and add-on versions, and `compat/suite-kit.yaml` keeps
  describing suite 1.11.0. papaia-manager 1.9.0 and papaia-me 0.2.0 stay pinned by their
  published digests, papaia-studio, papaia-data, papaia-flow and papaia-assist keep their
  ranges, and the workplace runs papaia-work 0.1.0 from its published images
  papaia-work-bff and papaia-work-web.
- Every pin resolves at its registry: `tools/check-image-pins check --mode=release`
  passes, and `compat/release-day-images.yaml` is empty.

### Known issue: the chat's sign-in through the identity provider fails behind the bundled proxy

Since 1.10.0 an installation behind the bundled proxy (the default) and without
`--allow-direct-port-access` gives the identity provider an address on the edge: locally
`https://auth.<env>.papaia.localhost:<edge port>`, with a domain `https://auth.<domain>`.
The chat fetches the provider's configuration from this address from inside its
container. A local name does not resolve there, and the chat trusts the platform CA and
public CAs but not the edge CA of `tls: internal` (`certs/edge-ca.crt`). The sign-in
through the identity provider then fails with an error, and since this release the chat
has no other sign-in. With a domain, the sign-in works only where the chat's container
reaches that address and the edge serves a certificate of a public CA. Not affected are
installations with `--reverse-proxy-provider=no_proxy` or `--allow-direct-port-access`:
there the chat reaches the identity provider at `https://host.docker.internal:8110`. A
follow-up release corrects the sign-in.

### Known issue: switching the chat off leaves it running

After `papaia-ctl setup --no-librechat`, `papaia-ctl start` does not stop the containers
of the profile `librechat` (LibreChat, its stores and the chat relay): `start` brings up
the profiles that are on and leaves the containers of a profile that is off as they are.
The proxy host of the chat stays as well, with its certificate, so the chat page is still
served, and `papaia-ctl status` gives no warning. Switching the chat off does not end the
chat sessions that were open before. The same applies to the web search, which
`--no-librechat` switches off with the chat, and to every other profile that `setup`
switches off. Workaround: after `setup --no-librechat`, run `papaia-ctl stop --clean-up
--profiles=librechat` once. It removes the six containers of the chat and nothing else of
the stack, and it keeps the chat's data (`--volumes` would delete it). The proxy host of
the chat then answers with an error; it can be removed in the proxy manager.

The known issues of 1.11.0 still apply.

## [1.11.0] - 2026-12-06

Release of suite 1.11.0: the core with the workplace papaia-work and Mein Bereich as
mandatory components, the chat as an optional profile and add-on contract generation 21,
with papaia-manager 1.9.0.

- `VERSION` is `1.11.0`. A version tag is refused unless `VERSION` is exactly the tag's
  version, and the core no longer accepts a test trust anchor
  ([ADR 0030](docs/adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)).
- The own images papaia-audit, papaia-chat-relay, papaia-docker-gate, papaia-egress,
  papaia-lifecycle, papaia-people and papaia-replay are built reproducibly with
  `tools/build-images build` for linux/amd64 and linux/arm64 and pinned as
  `<name>:1.11.0@sha256:<digest>`; the tag run publishes them to `ghcr.io/fidonis/` and
  signs them.
- The signed bill of materials `compat/suite-1.11.0.yaml` lists every image of the
  delivery, and each digest is signed with the release key in
  `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade` check every image without
  `--insecure-images`.
- Suite 1.11.0 serves the add-on contract window 1..21. It names papaia-manager
  `>=1.9.0,<1.10.0`, papaia-me and papaia-studio `>=0.2.0,<0.3.0`, papaia-data,
  papaia-flow, papaia-assist and papaia-connect `>=0.1.0,<0.2.0`, and paperless and the
  Qdrant add-ons qdrant and qdrant-connect `>=3.0.0,<4.0.0`. Suite 1.10.1 keeps their 2.x
  lines, so an installed 2.x add-on stays compatible while the core is upgraded.
  `compat/suite-kit.yaml` describes the same suite.
- papaia-manager 1.9.0 and papaia-me 0.2.0 are pinned by their published digests, and the
  workplace runs papaia-work 0.1.0 from its published images papaia-work-bff and
  papaia-work-web.
- Every pin resolves at its registry: `tools/check-image-pins check --mode=release`
  passes, and `compat/release-day-images.yaml` is empty.
- The signed bill of materials `compat/suite-1.11.0.yaml` names the two pairings of
  papaia-flow 0.1.0 that the list of 1.10.1 lacked, `papaia-me -> papaia-flow-me` (r, w,
  d) for Flow's part of Mein Bereich and `assist-gate -> papaia-flow-use` (r, w) for
  Flow's tools in the assistant, beside `assist-gate -> flow` (r, w). The upgrade leaves a
  pairing `papaia-me -> flow` confirmed on 1.10.1 in place, although papaia-flow 0.1.0
  does not declare it and Mein Bereich does not use it: remove it with
  `papaia-ctl pairing revoke --client=papaia-me --audience=flow`, and the next
  `papaia-ctl start` removes its scope.
- `papaia-ctl upgrade` does not confirm pairings: after the upgrade,
  `papaia-ctl pairing list` shows the list of 1.11.0, and
  `papaia-ctl pairing confirm --approve-pairings=<sha256>` records every pairing it adds,
  the two of Flow among them; a second host account then approves the write pairings with
  `papaia-ctl pairing approve`. Pairings confirmed by hand on 1.10.1 stay as they are.

### Known issue: under kritis, Mein Bereich shows the workplace's settings as unreachable

The kritis profile secures the links to the module services with TLS, and Mein Bereich
calls no module address over plain http under it. The workplace is reached over http
inside the installation, so under kritis Mein Bereich shows the workplace's settings as
unreachable until the workplace is reached over TLS
([#553](https://github.com/Fidonis/papaia/issues/553)). Nothing is sent in clear text.
The standard profile is not affected.

### Known issue: Flow cannot read the notification preferences a person stored

An add-on's service account that declares the audience `papaia-prefs` gets 401 from
`prefs`: the azp allow list of `prefs` names only the clients of confirmed pairings, and a
service account has none ([#530](https://github.com/Fidonis/papaia/issues/530)). With
papaia-flow 0.1.0 this is `svc-flow-notify`, so Flow works with its default notification
settings instead of the preferences a person stored in Me. Core 1.10.1 behaves the same;
the fix did not make it into 1.11.0.

### Known issue: a module that replays erasures needs the `lifecycle` profile

papaia-flow 0.1.0 replays the erasure journal when it is restored, so that what
`papaia-ctl person erase` deleted does not come back with a restore point. The journal
folder `$PAPAIA_BACKUP_DIR/erasure-journal` and the installation key
`security/erasure-hmac` come with the core's `lifecycle` profile. Without the profile,
the restore of such a module fails with `journal_unavailable`, and core 1.11.0 does not
check for the profile when it installs or starts the module. Add `lifecycle` to
`COMPOSE_PROFILES` in `src/.env` before installing papaia-flow.

### Known issue: the status sync of the federation needs a public address

Federation with an upstream identity provider was not part of the end-to-end acceptance
run of this release. The status sync of the federation reaches the upstream directory only
at a public address. papaia-egress refuses private addresses for its source `lifecycle`,
and `security/egress-internal-targets.yaml` cannot open a range for it yet. Sign-in
through the provider is not affected.

### Known issue: papaia-studio 0.2.0 does not declare the audiences of its channels

papaia-studio 0.2.0 declares neither the audience `papaia-studio` nor
`papaia-studio-assist`, so Mein Bereich, the Flow console, papaia-data and the assistant
cannot reach Studio's channels for tasks, handovers and assistant apps
([papaia-studio#21](https://github.com/Fidonis/papaia-studio/issues/21)).

### Known issue: the workplace gets no model answer until its routes take `professional_secret`

papaia-work 0.1.0 declares the class `professional_secret` for the aliases `papaia-chat`
and `papaia-structured` and sends no header `x-papaia-data-class`, so the model gateway
judges each of its requests as `professional_secret`. A route takes `internal` unless the
operator decided otherwise (`PAPAIA_MODEL_MAX_CLASS=internal` in `src/.env.example`), and
the gateway then refuses every model request of the workplace with `403 class_exceeded`.
Give both routes the class `professional_secret`, in the overlay
`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml` (`model_info.papaia_max_class` of the
alias's entry) or with `PAPAIA_MODEL_MAX_CLASS` in the root `.env` for every route, and
only for a model that may receive such data (docs/model-gateway.md).
`papaia-ctl doctor model_gateway_classes` and the start warning name add-ons only, not the
workplace.

### Known issues: open bugs

- Restore point R0 fails on a large volume with ENOSPC, and the upgrade continues
  ([#519](https://github.com/Fidonis/papaia/issues/519)).
- `external_proxy` on another host loses every core port after the 1.10 upgrade without
  warning ([#520](https://github.com/Fidonis/papaia/issues/520)).
- `service-account rotate` checks the new key with an audience Keycloak refuses and
  exits 1 ([#536](https://github.com/Fidonis/papaia/issues/536)).

### Changes of the 1.11.0 milestone merged into this release

- feat(work): the workplace papaia-work is a mandatory core profile `work`, with work-web
  (the interface), papaia-work-bff (sign-in, conversations, tools, model calls) and
  work-db (its PostgreSQL). Every setup switches it on, also for an installation of an
  earlier release; module-purge and `stop --volumes` for `work` are refused, and no
  service publishes a host port. Setup derives `WORK_PUBLIC_URL` as `work.<domain>`, the
  bundled proxy gets that host and `proxy list` names the forward for an external proxy.
  While the profile is on, start creates the client `papaia-work` with the roles
  `work-user` and `work-admin`. The workplace calls the gateway with a key of its own
  (`WORK_LITELLM_API_KEY`), an add-on offers its MCP servers by attaching
  papaia-work-bff, and the workplace's settings in Mein Bereich go through the audience
  `papaia-work-me`. `backup` archives `work-pgdata`, and `papaia-work-db-net` takes the
  next fixed block of the subnet pool, so no network of an installation moves (#555).
- feat(me): Mein Bereich and its preference store run on every installation. Every setup
  switches the profile `me` on and asks nothing about it; `--no-me`, module-purge and
  `stop --volumes` for `me` are refused. With an external identity provider, setup, start
  and the add-on commands write the azp allow list of `prefs` from the confirmed
  pairings, and `--me-account-url` sets the account page Mein Bereich links (#493).
- feat(chat): the chat (profile `librechat`: LibreChat, its stores and the chat relay) is
  optional and on by default, for a fresh install and after an upgrade.
  `setup --no-librechat` also switches off the web search; while the chat is off, its
  client gets no redirect and no origin, the chat relay retires its client and mapper,
  and `librechat clear-history` says that the chat is off (#495).
- feat(compat): add-on contract generation 21. An add-on that attaches a service of the
  profile `librechat` stays compatible while that profile is off, and what it brings for
  the chat lies unused until the profile is switched on. The window is 1..21 (#491).
- feat(compat): from 3.0.0 on, the add-ons qdrant and qdrant-connect are members of the
  suite: the core writes their chat entry and token mapper, and a module reaches their
  tool server through a confirmed pairing. Row 1.10.1 holds their 2.x line, so core
  1.11.0 keeps an installed 2.x add-on through the upgrade (#500).
- feat(gateway): every place that holds the gateway's master key or calls with it is
  listed with its reason in ADR 0031 (amendment 1) and docs/model-gateway.md, and
  `tools/tests/test_master_key_uses.py` refuses a new one (#496).
- feat(pki): operator functions of the platform PKI: `papaia-ctl pki status`, `renew`,
  `rotate-ca` and `purge`. A new CA comes in two steps, an intermediate of the company
  PKI can be staged instead, `PAPAIA_PKI_MODE=external` installs a complete set below
  `pki/external/` after checking it, and `pki status` exits 1 before a leaf or a CA ends.
  A PKI directory written by core 1.10 keeps its CA and its leaves (#502). The issued
  certificates are tested in real service containers as well (#505).
- feat(pki): Keycloak and papaia-lifecycle trust the company roots of the trust bundle,
  on top of the public CAs, for calls to an upstream identity provider; papaia-lifecycle
  is re-pinned to its rebuilt image (#509).
- fix(addon): `addon uninstall` without `--purge-data` keeps the add-on's configuration
  files in `addons/<name>/` with its volumes, so a later install uses both again; only
  the module key goes, and the next `addon start` makes a new one (#526).
- fix(chat-relay): with an external identity provider, the chat relay takes the realm
  from `OIDC_ISSUER` and reaches it at the issuer's origin, instead of restarting in a
  loop; its image is rebuilt and re-pinned (#522).
- fix(smtp): start and the add-on commands derive the relay's sender name and From
  header from the installation's name, as setup does, so the relay follows a renamed
  installation on the next start (#485).
- fix(setup): with direct ports, papaia-manager, LiteLLM and Qdrant are reached at
  `http://localhost:<port>` instead of the host name the bundled Keycloak serves with
  HSTS; setup derives an address an earlier release put there again (#498).
- fix(images): the audit image takes BusyBox 1.37.0-r32 (CVE-2026-140044) (#489).
- fix(rag): qdrant v1.20.3, qdrant-mcp-rbac 0.5.1 and qdrant-ingest 1.1.1, the latter two
  with OpenSSL 3.5.10-1~deb13u1 (#549).
- chore(deps): firecrawl 2.11.890 (#552); firecrawl-mcp-server stays pinned by the
  digest reviewed with the bump, with a tag exception, after upstream moved its tag
  (#554); mongo 8.3.17 re-pinned to the rebuilt upstream image (#501).
- chore(deps): the core tools vendor kit 0.2.0; the naming register gains the audience
  and client `papaia-work-me` (#551).
- docs(audit): docs/audit.md names the read routes each Manager release calls (#548).

## [1.10.1] - 2026-12-05

Release of suite 1.10.1: the core with what it adds for the modules (add-on contract
generation 20), so Data, Flow and the assistant are part of the suite again, with
papaia-manager 1.8.1.

- `VERSION` is `1.10.1`. A version tag is refused unless `VERSION` is exactly the tag's
  version, and the core no longer accepts a test trust anchor
  ([ADR 0030](docs/adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)).
- The own images papaia-audit, papaia-chat-relay, papaia-docker-gate, papaia-egress,
  papaia-lifecycle, papaia-people and papaia-replay are built reproducibly with
  `tools/build-images build` for linux/amd64 and linux/arm64 and pinned as
  `<name>:1.10.1@sha256:<digest>`; the tag run publishes them to `ghcr.io/fidonis/` and
  signs them.
- The signed bill of materials `compat/suite-1.10.1.yaml` lists every image of the
  delivery, and each digest is signed with the release key in
  `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade` check every image without
  `--insecure-images`.
- Suite 1.10.1 names papaia-data, papaia-flow and papaia-assist `>=0.1.0,<0.2.0` and
  papaia-studio `>=0.2.0,<0.3.0`; papaia-studio is not part of the
  delivery's bill of materials. `compat/suite-kit.yaml` describes the same suite, so
  `pk-check bom` counts 9 repos with a kit. papaia-manager 1.8.1 stays pinned, in the
  manager range of suite 1.10.1 (`>=1.8.0,<1.9.0`).
- Every pin resolves at its registry: `tools/check-image-pins check --mode=release`
  passes, and `compat/release-day-images.yaml` is empty.

### Known issue: `addon uninstall` without `--purge-data` removes the add-on's settings

`papaia-ctl addon uninstall <name>` without `--purge-data` keeps the add-on's volumes, but
removes its configuration folder `<config>/addons/<name>/`, including the `.env` with the
values its install generated or asked for
([#523](https://github.com/Fidonis/papaia/issues/523)). A later `addon install` creates new
values, so a database password or an encryption key no longer fits the data in the kept
volumes, although the uninstall says that a later install uses them again. Core 1.11.0
removes the folder only with `--purge-data`.

Until then, before `addon uninstall` without `--purge-data`, copy
`<config>/addons/<name>/.env`. After the new `addon install` and before the first
`addon start`, take every value from the copy except `PAPAIA_MODEL_KEY`: the uninstall
revoked that key, and the next `addon start` creates a new one.

### Known issue: Flow cannot read the notification preferences a person stored

An add-on's service account that declares the audience `papaia-prefs` gets 401 from
`prefs`: the azp allow list of `prefs` names only the clients of confirmed pairings, and a
service account has none ([#530](https://github.com/Fidonis/papaia/issues/530)). With
papaia-flow 0.1.0 this is `svc-flow-notify`, so Flow works with its default notification
settings instead of the preferences a person stored in Me. Core 1.10.0 behaves the same.
The fix is planned for core 1.11.0: such an account gets read access to preferences,
never write access.

### Known issue: a module that replays erasures needs the `lifecycle` profile

papaia-flow 0.1.0 replays the erasure journal when it is restored, so that what
`papaia-ctl person erase` deleted does not come back with a restore point. The journal
folder `$PAPAIA_BACKUP_DIR/erasure-journal` and the installation key
`security/erasure-hmac` come with the core's `lifecycle` profile. Without the profile,
the restore of such a module fails with `journal_unavailable`, and core 1.10.1 does not
check for the profile when it installs or starts the module. Add `lifecycle` to
`COMPOSE_PROFILES` in `src/.env` before installing papaia-flow.

### Changes of the 1.10.1 milestone merged into this release

- feat(addons): the core's support of the modules is add-on contract generation 20
  (additive, `min` stays 1): the azp allow list of every add-on audience, the audit client
  certificate of a module add-on before it starts, `PAPAIA_MODE=suite` for add-ons and the
  clients of the names the papaia-kit 0.1.1 register adds. Modules that rely on it declare
  `addon_api: [20]`, and a core below 20 refuses them. `compat/suite.yaml` gets the row of
  suite 1.10.1 with the window 1..20; the 1.10.0 row now ends below 1.10.1 (#492).
- feat(addons): the core writes one azp allow list per audience that an active add-on
  declares in `exposes`, in the kit's format, at
  `security/addon-azp/<audience>/azp-allowlist.json`. Render (setup, start, addon install,
  addon start) creates the folder before the containers start and writes an empty list
  while there is none, so the server starts and refuses every token; the realm sync
  releases every client of a confirmed pairing for the audience the pairing assigned, with
  the pairing's effects, and withdraws it when the pairing is revoked. A list of an audience
  that no active add-on declares any longer is removed. Every write and removal is one
  `papaia.audit/1` row (#486).
- feat(addons): `addon install`, `addon start` and `start` issue the audit client
  certificate of an add-on installed as `papaia-studio`, `papaia-data`, `papaia-flow` or
  `papaia-assist` before its containers start, when `infra/audit/clients/<add-on>` holds no
  usable certificate, under the rules of the profile sources. `audit cert <add-on>` stays
  the rotation. `PAPAIA_MODE` is `suite` for every add-on unless the root `.env` sets
  another value (#487).
- fix(addon): `addon install` and `addon start` accept `--test-trust-anchor=FILE` on a
  pre-release core, for the image check of the add-on only, under every rule of ADR 0030
  (amendment 3). `addon upgrade` and `addon rollback` keep refusing the option (#490).
- fix(start): one add-on that cannot be prepared or does not come up no longer stops
  `start`. It is named and left out; the other add-ons, the core and every later step still
  run, and `start` ends with exit 3 and the list of the add-ons that did not start
  (`papaia-ctl addon start <name>` brings each back). A distributed installation does the
  same on each node (#483).
- fix(addon): every compose call for an add-on pulls its images through
  `PAPAIA_IMAGE_MIRROR` when one is set, as the image check verifies them, also on the
  nodes of a distributed installation. The core's overrides are chosen again from the
  add-on networks that exist, so an add-on that did not start no longer fails the core's
  `up` (#508).
- fix(start): a first `start` attaches the core to every network of an add-on that a core
  override joins (app, front, isolated and egress network). An add-on that `start` started
  again once its model key existed is no longer named as not started (#514).
- fix(start): with `PAPAIA_SUBNET_POOL`, `start`, `restore` and `upgrade` accept the
  own-range networks of an add-on installed from a directory not named like the add-on:
  the networks are named after the add-on's Compose project, as Docker names them (#529).
- fix(startgate): the start gate names the wildcard app host of an add-on
  (`*.<app domain>`) by a regular expression that matches one label in front of the app
  domain and nothing else; a host named exactly keeps its own key, and any other use of `*`
  is still refused (#484).
- fix(upgrade): a failed upgrade can be retried. `platform_version` is stamped only after
  the target's configuration was rendered; a run taken over from an earlier release whose
  restore point R0 was written unencrypted is retried or resumed without an operator key;
  the new stage-0 check `upgrade-preflight` names the backup recipient, the confirmed
  backup target, the room for twice the last restore point and a dry render of the
  target's configuration, all findings at once and before any backup, stop or checkout
  (exit 2). The preflight protects upgrades that start from 1.10.1 (#524).
- fix(uninstall): `uninstall --addons` runs a second `down` of every active add-on once the
  core containers are gone, so `uninstall --clean-up --addons` on a running stack also
  removes the add-on networks the core was attached to (#535).
- fix(backup): the archive containers of the backup run with `--log-driver=none`, so an
  archive no longer exists a second time in the container's log on the host while it is
  written (#532).
- fix(chat): the shipped LibreChat configuration hands a document attached to a message to
  the model as the text the configured parsers extract
  (`fileConfig.defaultLLMDeliveryPath.fallback: text`); since LibreChat v0.8.9 the model
  saw only the file name (#533).
- fix(chat): the title of a generated tool-server entry is reduced to what LibreChat
  accepts, so no module's catalog title can stop the chat ("Workflows in the chat (Flow)"
  becomes "Workflows in the chat Flow") (#513).
- fix(audit): the realm sync keeps `access-report-inputs.json` when only its `written_at`
  would change, so `inputs_written_at` in the permission report is the time the inputs
  last changed (#482).
- fix(realm): `assist-api` gets its own audience scope at sign-in. While the assistant
  serves `assist-api`, the realm sync assigns `aud-assist-api` as an optional sign-in
  scope of `assist-api`, never a default scope and without a role, so a person who signs
  in at the assistant gets a token for `assist-api` and is no longer sent back to the
  sign-in. `assist-api` exchanges no token, and its `azp` allow list still names only
  the clients of confirmed pairings. An assistant that asks for the scope needs this
  core: an older core refuses its sign-in with `invalid_scope` (#537).
- fix(realm): a person signed in at the assistant or at Flow's console gets the module
  roles where each of them reads them, and the assistant's code-flow sign-in with
  `aud-assist-api` passes. The scope `aud-assist-api` also carries the flat claim `roles`
  (the realm roles of the token scope, no role added), for the assistant's own sign-in and
  for the exchange of `papaia-me`; `flow-console` gets Keycloak's scope `roles` beside
  `papaia-person`, so its tokens carry `realm_access`. The person policies
  `papaia-person-<a>-client-credentials` and `papaia-person-<a>-exchange` run in
  Keycloak's strict mode: before, the first one also refused a person's code-to-token
  request with the scope of a person-only audience (400 `invalid_grant`).
  `client_credentials` with that scope and an exchange without `sid` stay refused. The
  realm sync applies all three on the next `start` or `realm sync`; the modules need no
  change (#538).
- fix(images): the Debian-based own images take OpenSSL `3.5.10-1~deb13u1`
  (CVE-2026-107494, CVE-2026-124709) into their `debian-fixes` stage (#534); the audit image
  takes BusyBox 1.37.0-r32 (CVE-2026-140044) into its `alpine-fixes` stage (#488).
- chore(deps): the core tools vendor papaia-kit 0.1.1; its register adds the Flow
  audiences and clients `papaia-flow-use` and `papaia-flow-me`, which the realm sync creates
  (#481). mongo 8.3.17 is re-pinned to the rebuilt upstream image with the same MongoDB
  (#499).
- chore(compat): Studio, Data, Flow and the assistant are cells of suite 1.10.1 again
  (#494); `VERSION` `1.10.1-rc.1` with the own images re-pinned was the release candidate
  (#497).

## [1.10.0] - 2026-12-02

Release of suite 1.10.0: the core, papaia-manager 1.8.1, Mein Bereich (papaia-me 0.1.1), the
connection registry (papaia-connect 0.1.0), the add-ons of papaia-addons 1.4.0 with the MCP
servers qdrant-mcp-rbac and paperless-mcp-rbac, and papaia-knowledge-map 0.3.0. Studio, Data,
Flow and the assistant follow with 1.10.1.

- `VERSION` is `1.10.0`. A version tag is refused unless `VERSION` is exactly the tag's
  version, and the core no longer accepts a test trust anchor
  ([ADR 0030](docs/adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)).
- The own images papaia-audit, papaia-chat-relay, papaia-docker-gate, papaia-egress,
  papaia-lifecycle, papaia-people and papaia-replay are built reproducibly with
  `tools/build-images build` for linux/amd64 and linux/arm64 and pinned as
  `<name>:1.10.0@sha256:<digest>`; the tag run publishes them to `ghcr.io/fidonis/` and
  signs them.
- The release key is pinned in `compat/release-key.pub`. The signed bill of materials
  `compat/suite-1.10.0.yaml` lists every image of the delivery, and each digest is signed
  with the release key in `ghcr.io/fidonis/papaia-signatures`, so `start` and `upgrade`
  check every image without `--insecure-images`.
- Every pin resolves at its registry: `tools/check-image-pins check --mode=release`
  passes, and `compat/release-day-images.yaml` is empty.

### Changes of the 1.10.0 milestone merged into this release

- feat(knowledge-map): the profile runs the published papaia-knowledge-map 0.3.0, pinned by
  its published index digest (linux/amd64, linux/arm64), with the list of the variables the
  image reads generated from the release tag (`src/ai/knowledge-map/service-env.json`,
  `python -m lib.knowledge_map_env generate|check`). Every request passes the platform kit's
  check chain: exactly the audience `mcp-knowledge-map`, a client of the map's azp allow
  list, persons only, roles from the flat `roles` claim, an https issuer. The core writes
  the list into `security/knowledge-map/azp-allowlist.json` (`setup` and `start` before the
  server starts, the realm sync once the realm is in line; removed with the profile):
  `librechat`, which reaches the map directly with the person's token like every tool
  server of the suite (`AUTHZ_TRUST=platform`, ADR 0029), and the clients of assigned
  pairings with `mcp-knowledge-map`. The server inventories the connected MCP servers from
  the platform catalog, mounted read-only; the rendered manifests name a server by its
  catalog id wherever the declared chat server name identifies one catalog entry, and
  `lints.yaml` reports `target_not_in_catalog` and `key_tools_not_in_catalog`.
  An installation of `1.10.0-rc.1` with the profile on is carried over by `setup`:
  `KM_EXTRA_AUDIENCES` and `KM_ALLOWED_AZP` are dropped from `ai/knowledge-map/.env` (a
  value that was set is named; a caller that forwarded a token of another audience
  exchanges it for `mcp-knowledge-map` instead), and a non-https `OIDC_ISSUER` or a
  `KM_OIDC_JWKS_CACHE_TTL` outside 30 to 3600 seconds is named, since the server does not
  start with either.
- refactor(connect): the connection registry is the profile `connect` of papaia-connect 0.1.0
  (formerly `connections`, papaia-connections): `setup --connect`/`--no-connect` and
  `--enable-connect=true|false`, variables `CONNECT_*` in `infra/connect/.env` and
  `ME_CONNECT_CA_FILE`, `ME_CONNECT_CERT_FILE`, `ME_CONNECT_KEY_FILE`, role `connect-admin`,
  audience `papaia-connect`, `secrets rotate connect/credentials`.
  An installation of `1.10.0-rc.1` with `connections` switched on is not migrated: on rc.1,
  `setup --no-connections` and `stop --clean-up --profiles=connections --volumes` remove the
  profile and its data before the upgrade; `setup --connect` switches the registry on again.
- chore(images): `me-web` and `prefs` run the published papaia-me 0.1.0, `connect` and
  `connect-migrate` the published papaia-connect 0.1.0, each pinned by its published
  index digest (linux/amd64, linux/arm64), with the lists of the variables each image
  reads regenerated from the release tag. Both leave `compat/release-day-images.yaml`.
- chore(images): the manager runs the published papaia-manager 1.8.1, pinned by its
  published index digest (linux/amd64, linux/arm64). It leaves
  `compat/release-day-images.yaml`, which now lists no image, so the release mode of
  `tools/check-image-pins` no longer stops at the list. 1.8.1 reads an add-on's compose
  project from its deployment entry, as the core records it.
- fix(images): `me-web` and `prefs` run the published papaia-me 0.1.1, pinned by its
  published index digest (linux/amd64, linux/arm64), with the list of the variables the
  image reads regenerated from the release tag. 0.1.1 takes the fixed zlib package of
  Debian bookworm into the image (CVE-2026-85091); the variables it reads are unchanged.
- fix(images): `tools/check-image-pins` reads the bill of materials as the start check
  does. An image whose digest `compat/image-exceptions.yaml` releases from the tag rule
  is resolved by its digest alone, as its compose pin is. For an image the core does not
  pin itself (an add-on or MCP image, pinned by the repository that lists it), a tag
  that moved upstream since that repository pinned it is a notice instead of a finding;
  its digest must still be served.
- fix(compat): `compat/suite-kit.yaml` names the kit build papaia-addons 1.4.0 vendors at
  its tag, an earlier build of kit 0.1.0 (commit `849e344`) that only its CI jobs use,
  instead of the release build; no add-on image carries the kit.
- docs(licenses): `THIRD_PARTY_LICENSES.md` lists the image of the connection registry,
  `ghcr.io/fidonis/papaia-connect` 0.1.0 (MIT), and its database `connect-db`.
- chore(images): `qdrant-mcp` runs the published qdrant-mcp-rbac 0.5.0, pinned by its
  published index digest (linux/amd64, linux/arm64). It serves exactly the 14 operations of
  `src/ai/rag/exposes.yaml`, `describe_access` and `check_access` among them, and refuses
  input outside their schemas instead of converting it.
- fix(addon): `addon install` lists the add-on's images with the `.env` install and start
  will leave for `up`: the bundle `.env` of the configuration, if any, completed with the
  keys of the add-on's `.env.example`, each value set later (generated secret, prompt answer,
  model key, client secret) replaced by a stand-in and a `default_from_core` key given the
  core's value, listed twice with two stand-ins that must give the same images. Before, the listing used a bundle `.env` that does not exist
  before the install and a checkout `.env` a source checkout does not have, so every module
  with a required variable stopped with "Could not list the images". An image that depends
  on a value set later is refused before anything is written. A cold `start` with an
  add-on whose compose file requires the module key (papaia-assist) stopped at the image
  check and at `up`, since `start` makes the key only once LiteLLM runs: until then the
  add-on's containers get the stand-in `papaia-pending` (the bundle `.env` keeps the empty
  value), the image check lists it with two stand-ins there, and `start` starts the add-on
  again with the key it made.
- fix(audit): the model gateway delivers the rows of its class guard to `papaia-audit` as
  the audit source `litellm`, as ADR 0031 describes; until now they stayed in
  `audit/outbox/litellm.jsonl`. `start` issues the source's client certificate for the
  profile `litellm` (`audit cert litellm` rotates it), the gateway mounts it read-only and
  joins `papaia-audit-ingest-net`, and a thread of the gateway sends the outbox over mutual
  TLS, at most 500 rows per request; a row leaves the outbox only once acknowledged. A
  gateway on another node than the controller keeps its rows in that node's outbox.
- fix(catalog): an add-on's user interface gets the public address the core gives its
  `integration.nginx` entry (`<host key>.<domain>`, locally
  `<host key>.<env>.papaia.localhost` on the edge port) when neither `.env` sets
  `<HOST_KEY>_HOST`; a placeholder such as `CHANGE_ME` counts as unset. `addon install`
  refused every module with a user interface ("no public https address for host key"),
  since `setup` writes no such key. A prompt's `default_from_core: <HOST_KEY>_HOST` and a
  `CHANGE_ME` key `<HOST_KEY>_HOST` of the add-on's own interface take the same address,
  at install (also in the image listing before it) and in the upgrade plan.
- feat(me): Mein Bereich is an optional module like the connection registry: `setup --me` /
  `--no-me` and `--enable-me=true|false`, prompted with the default on; a first setup without
  a choice switches it on, a later one keeps the stored choice, so an installation set up
  without it stays without it. `module-info` and `module-purge --module=me` (data:
  `prefs-pgdata`; settings: `infra/me/.env`, `ME_PUBLIC_URL`, the module list and the file of
  the database password, the generated values kept, so the settings need no data) and
  `stop --clean-up --volumes --profiles=me`. The connection registry runs without it:
  `papaia-me` leaves its person clients and the pairing `papaia-me` -> `papaia-connect`
  stays inactive. Where Me's mail test cannot be set up (the mail relay on and no https
  address of Mein Bereich, as with `no_proxy`), a first setup without a choice leaves it off
  with a warning; `--me` stops there at the variable named. With an external identity
  provider a first setup without a choice leaves it off with a warning as well: nothing
  writes the allow-list of `prefs` there yet (#448); `--me` switches it on anyway. There
  `ME_OIDC_CLIENT_SECRET` is `REPLACE_WITH_VALID_SECRET` like the other client
  secrets, and the manual steps of `setup` list the client `papaia-me` with its callback
  while the profile is on.
- fix(realm): under the client policy `papaia-hardening`, Keycloak 26.7 refuses an update of
  a managed client that names only some of its fields (400) or fails on it (500). So
  `papaia-ctl service-account rotate` failed on every installation after its first start, the
  role sync could not align the secret of `papaia-me`, and the realm sync could not remove
  the chain holder or chat relay mark from a managed client. Every client update now carries
  the client's switches and attributes. The realm sync also stays free of changes on its
  second run: the `groups` mapper of `papaia-person` names `multivalued` as Keycloak stores
  it after the first sign-in, and an update that names sign-in addresses names the web
  origins as well. The Keycloak live tests follow the hardened realm.
- fix(lifecycle): `render` makes the installation key `security/erasure-hmac` also without
  the profile `lifecycle` while an active add-on has erasure writers (the services of its
  actions `erasure-replay` and `person-erase` and of its personal-area entry). Such an
  add-on mounts the key in any case; without it Docker made a directory in its place, the
  add-on's key copy failed, and the directory then stopped the render once the profile was
  switched on. An empty directory there is now replaced by the key, one with content stops
  the render. The journal file and its mount still come with the profile only.
- fix(addon): the keys of an add-on's environment the core owns (`PAPAIA_PROJECT`,
  `PAPAIA_CONFIG_DIR`, `PAPAIA_PKI_DIR`, `PAPAIA_SECURITY_PROFILE`, `PAPAIA_MODE`;
  `tools/lib/addon_core_env.py`) always come from the root `.env`. A module's
  `.env.example` that named one shadowed or blanked the core's value: papaia-assist's
  `PAPAIA_PKI_DIR=` made Compose bind `./pki` next to the bundle, so the assistant ran
  without the certificates the core issued for it, and papaia-flow seeded its own project,
  security profile, PKI directory and mode. `addon install` and `addon upgrade` no longer
  seed these keys or ask for them, every `docker compose` of an add-on (on a node as well)
  gets them last in an env file of their own with the core's values (empty when the root
  `.env` lacks one; the core writes no `PAPAIA_MODE`), and the copy of the bundle `.env` in
  the add-on checkout carries the core's values. A bundle `.env` an earlier core seeded
  keeps its lines, which win nowhere.
- fix(compat): `compat/suite-kit.yaml` records that the MCP servers vendor no kit. Neither
  `qdrant-mcp-rbac` nor `paperless-mcp-rbac` has a `kit.lock` or a `papaia-kit`
  dependency, yet their entries named kit builds (a build of 0.1.1, and the release 0.1.0
  with a `kit` field). Both entries now carry neither `kit` nor `kit_build`, so
  `pk-check bom` counts 9 repos with a kit.
- fix(addon): each add-on runs in a Compose project of its own name, recorded in its entry
  of `deployment.yaml` (`project`) by `addon install`. The project was the name of the
  add-on's directory, and the suite modules all ship `deploy/papaia-addon`, so they shared
  one project and its volumes (`papaia-addon_<key>`): `up` of one reported the others'
  containers as orphans, `addon upgrade` and `addon rollback` of one (`up --remove-orphans`)
  removed them, and the backup of one add-on took every volume of the project. An add-on
  an earlier core installed keeps the directory name, under which its containers and volumes
  exist, also after a re-install from another directory; two of them that shared a project,
  and an add-on named like the core's project, are refused at install. Backups, status,
  doctor, the subnet pool and the nodes of a distributed installation use the same project;
  `addon upgrade` to a directory of another name is allowed once the project is recorded.
- fix(render): quote the hash labels of the generated overrides (#438)
- chore(compat): suite 1.10.0 is the core, papaia-manager, Me, the first-party add-ons and
  the connection registry. The candidate row of `compat/suite.yaml` and
  `compat/suite-kit.yaml` no longer name papaia-studio, papaia-data, papaia-flow and
  papaia-assist: the four modules follow with 1.10.1, together with what the core adds for
  them. Until then `addon check` judges them by the add-on contract alone and notes that the
  matrix lists no version of them, and the platform catalog lists them as add-ons outside the
  suite (`trust: addon`); Me is the module of the delivery bill of materials, and
  `pk-check bom` counts 5 repos with a kit.
- ci(deps): bump astral-sh/setup-uv from 10.3.3 to 10.4.0 (#437); every workflow uses the
  same pinned release
- chore(deps): bump the compose-patch group: LibreChat v0.8.9, its RAG API v0.9.1 and
  Firecrawl 2.11.807 (#428)
- fix(localai): pull the metal backend under launchd and purge the v4.12 state (#419)
- fix(librechat): generate conversation titles in the user's language (#418)
- fix(addon): run the add-on's clean-up action and drop its chat content on uninstall
  (#416). The action marked `on_uninstall: true` runs on `addon uninstall --purge-data`
  (formerly `--clean-up`). The key is add-on contract generation 19: `ADDON_API`
  `current=19` (`min` stays 1); a core below 19 reports an add-on that sets it
  `INCOMPATIBLE` (`actions.<name>.on_uninstall`).
- fix(localai): name the reason and warn from a container when a native job is retired
  (#414)
- fix(setup): leave no template configuration behind when a first setup is refused (#413).
  A root `.env` that no setup wrote takes the keys it lacks from the template, so the
  addresses it derives are those of a first setup.
- docs(localai): point the intel mmap hint at the overlay (#432)
- fix(litellm): start without a local ca under external oidc (#434)
- feat(litellm): recreate litellm when its rendered configuration changes (#412)
- fix(localai): remove model configs that left the overlay (#411)
- chore(deps): Apache Tika 4.2.0-1 (#408), qdrant-ingest 1.1.0 (#430), Qdrant v1.20.2 (#407),
  firecrawl-mcp-server `92feb48` (#406), LiteLLM 1.110.2 (#405). These and the three images
  of #428 are pinned as `<name>:<tag>@sha256:<digest>` like every other core image; the
  firecrawl-mcp-server tag exception moves to the new digest.
- The optional `pki` profile (#423) and the second renderer of the platform services
  catalogue (#436) are not part of this release line: the platform PKI (ADR 0019) and the
  platform catalog stay the ones described in `docs/pki.md` and `docs/architecture.md`. Their
  decision records were renumbered (0017 and 0019 are taken): ADR 0036 now describes the
  platform catalog that ships and stays proposed, with the entries of Firecrawl and the
  knowledge map to follow with papaia-work (#435); ADR 0037 is superseded by ADR 0019, and
  its operator functions (renewal, CA rotation, company CA, external mode) continue in #442.

### Mein Bereich runs the image with the fixed pam packages of its base

- `me-web` and `prefs` run the image built from papaia-me `releases/0.1.0` (2ac8fa8) in
  place of the candidate 3e5f490 named below. The image of 3e5f490 carried the pam packages
  of its Debian base at 1.5.2-6+deb12u2 (CVE-2025-6020, high, fix available); the new one
  carries 1.5.2-6+deb12u3. The other changes since 3e5f490 are documentation, tests and checks of
  papaia-me; the variables `me-web` and `prefs` read are unchanged.
- Pinned by the index digest of the reproducible build of that commit (linux/amd64,
  linux/arm64) in both compose pins and `src/infra/me/service-env.json`, with the source
  commit and the entry in `compat/release-day-images.yaml`. No other pin moves.

### The test message by mail of Mein Bereich goes through the platform's mail relay

- `me-web` and `prefs` run the image built from papaia-me `releases/0.1.0` (3e5f490), the
  release candidate with the test message per channel on the page "Benachrichtigungen";
  pinned by its index digest (linux/amd64, linux/arm64), with the regenerated list of the
  variables it reads and its entry in `compat/release-day-images.yaml`.
- `prefs` gets `PREFS_SMTP_HOST`, `PREFS_SMTP_PORT` (587), `PREFS_MAIL_FROM`,
  `PREFS_INSTALLATION_NAME` and `PREFS_NOTIFICATIONS_URL`. Setup and every `start` derive
  them into `infra/me/.env`: with the profiles `me` and `smtp` on, the relay `smtp-relay`,
  the relay's sender address, the name of the installation (the one the relay writes into
  `From`) and the https link to the page "Benachrichtigungen" (`<ME_PUBLIC_URL>/notifications`).
  Without `smtp` they are empty and the mail test answers that the mail exit is not set up.
  A change at `start` is one `papaia.audit/1` row naming the variables, never their values.
- Behaviour change of `setup` and `start`: with the profiles `me` and `smtp` on, a sender
  address outside `SMTP_RELAY_SENDER_DOMAINS`, an `ME_PUBLIC_URL` without https or an
  installation name of more than 60 characters stops them before anything starts, with the
  variable named. `prefs` holds no credential of a mail server; the relay is unchanged.
- Distributed installations: where the relay runs on another node than the controller
  (preset `dmz-split`), the link carries `smtp-relay:587` from the controller to the relay's
  node for `prefs`, as it does for Keycloak; `topology firewall` lists it.

### `start` issues the audit source certificates of Mein Bereich and the connection registry

- `start` (one host and distributed) issues the client certificate of the audit sources
  `papaia-me` (profile `me`) and `papaia-connect` (profile `connect`) after the audit
  store's own material and before the first container, when the folder
  `infra/audit/clients/<source>` holds no usable one (a file missing, another CA, not signed,
  expired, wrong name or purpose, key not matching, fingerprint not listed). Before, only
  `papaia-ctl audit cert` wrote them, a step no guide named, and `me-web`, `prefs` and
  `connect` of a new installation restarted in a loop. A usable certificate is never
  replaced (`audit cert` stays the rotation); profiles that are off and add-on sources get
  nothing. Each issue is one `papaia.audit/1` row without key material; a failure stops
  `start` with exit 2 before anything starts. `docs/audit.md` now lists `papaia-connect`
  among the sources.
- Run as root, `start` and `audit cert` hand the files of these two client folders to
  uid 10001, the user of `me-web`, `prefs` and `connect` (key 0600); the folder stays
  root's with mode 0711, so that user cannot change its entries. A usable certificate that
  is not handed over yet is handed over without being replaced. Run as root, nothing in a
  client folder is followed: a symbolic link, hard link or special file at one of the three
  names is replaced by a new file, `ca.crt` included, and a client folder that is a link
  stops `start`. Run
  as another account on Linux, `start` warns that the services cannot read the folder.
- Behaviour change of `start`: a profile given with `--profiles` or an exported
  `COMPOSE_PROFILES` that no compose file of the core declares stops `start` with exit 2 at
  this step; one in the installation's `.env` is named with the way out and left out.

### `uninstall --clean-up` removes the volumes of switched-off profiles

- `uninstall --clean-up` takes the core down with every profile the Compose files declare
  (from `docker compose config --profiles`, so Compose 2.20.0 is enough) and the core
  overrides, then removes every volume and network left with the label
  `com.docker.compose.project=<project>` of the installation and lists them. Before, the
  volumes of a profile switched off earlier stayed, among them the keys of the connection
  registry. Nothing without the label is touched and nothing is pruned. A resource that cannot
  be removed fails the command (exit 1) with its name and the command that removes it, and the
  config directory is kept. `uninstall` without `--clean-up` and `stop --clean-up [--volumes]`
  are unchanged.

### Edge certificates from a name-constrained edge CA

- With the bundled Nginx Proxy Manager and `tls: internal`, every host name papaia-ctl
  creates is served over https with a certificate of the installation's edge CA
  (`certs/edge-ca.crt`, ADR 0035). A fresh installation no longer answers https requests at
  the edge with TLS alert 112, and no certificate is set up in the proxy's admin UI.
- The edge CA is separate from the platform CA and the Keycloak CA. Only its public root
  is in `certs/`; its key and the leaves with their keys stay on the host in `pki/edge/`
  (mode `0600`, a directory no service mounts); critical name constraints limit it to the base
  domain and the app domain (locally `<env>.papaia.localhost` and
  `<env>.papaia-apps.localhost`), so it cannot sign any other name. Its leaves carry
  `serverAuth` only and exactly the names of one proxy host, for 90 days. A host name or base
  domain longer than the 64 characters of an X.509 common name is served all the same.
- `setup`, `start`, `addon start` and `certs renew` issue, renew (30 days or less left, or
  other names) and remove the leaves under one lock; `npm-provision` uploads them as custom
  certificates and sets them on the hosts papaia-ctl creates. A certificate the operator set
  stays, also on a host for which no leaf applies; forcing https and HSTS are unchanged. Each issue, renewal, removal, upload and
  deletion is one `papaia.audit/1` row without key material; a run with nothing to do
  writes nothing and makes no write to the proxy.
- `doctor certs` and `certs status` include the edge CA and its leaves. On macOS `setup`
  offers to trust the edge CA in the login keychain for TLS server certificates only.
- With a PEM bundle as answer to row 3 nothing changes.
- `edge` is a reserved module name of the platform PKI (`<config>/pki/edge/` belongs to the
  edge CA).

### Keycloak alone after a restore with the core overrides

- The step of a restore that starts Keycloak alone before the pending post-restore step
  now hands Compose the core project as `start` does: the compose file, the core overrides
  (among them the subnet-pool override of `PAPAIA_SUBNET_POOL`) and the env file. Before,
  it passed neither override, so with a subnet pool Compose saw another definition of a
  core network and tried to recreate it under the services still using it; a scoped
  restore (`--only=module:me`, `--only=module:connect`) into a running stack then
  ended with exit code 3 and `Keycloak could not be started on its own`. Its service list
  and the image list of the Keycloak profile use the same arguments. The order is
  unchanged: images checked, Keycloak started alone, the post-restore step, then the
  modules; a failure still starts no module.

### Pairing approval by a second account through sudo

- `sudo tools/papaia-ctl pairing approve` by a second host account works in the
  configuration directory of the account that set the installation up. As root, the
  `pairing` commands also trust `security/pairings.yaml` and `security/` when they belong to
  the owner of the configuration directory; that directory must not be a symbolic link or
  writable by group or others. A third owner, a group- or other-writable file or folder and
  a symbolic link are refused. Before, every such approval stopped with "owned by uid ...,
  not by the user running papaia-ctl" (exit 2).
- As root, the pairing commands write only through directory descriptors without following
  a link and hand everything they create (the new `pairings.yaml`, the lock file, the audit
  outbox) to the owner of the configuration directory with mode `0600`; nothing below it
  belongs to root afterwards, and the owner's next `start` assigns the pairing. Without root
  nothing changes; the realm sync, the federation file and the Paperless name list keep
  their rule. The audit row of the approval names the second account.
- README, `docs/architecture.md` and the operator handbook state what the second approval
  guarantees and what it does not: it is an organisational control with audit evidence, not
  a barrier against the account that owns the configuration directory and holds the
  identity provider's admin credentials. ADR 0034.

### Test trust anchor in restore

- `restore` and `restore-scoped` take `--test-trust-anchor=FILE` on a pre-release core, with
  the rules of ADR 0030 (amendment 2). It reaches only the image checks of the restore: the
  images of the Keycloak profile with the runner of the admin steps before the pending
  post-restore step, the images of each restored add-on before it starts and, for a whole
  restore, the check of the `start` it ends with. A release core refuses the option before
  reading anything else; a banner opens and closes the command and each check writes one
  `papaia.audit/1` row (event `test_trust_anchor_used`, operation `restore`). Without the
  option a candidate with a `test` bill of materials still stops the restore with exit code
  3 before Keycloak starts; the `delivery` path is unchanged.

### Runner of the Keycloak admin steps checked and mirrored; failed role sync fails start

- On a host where the bundled Keycloak publishes no port, the image of the one-shot
  container the admin steps run in (the `papaia-manager` pin) counts as an image of the
  installation (ADR 0033): the image check of `start`, `upgrade`, `restore` and the add-on
  commands checks it with digest and signature against the bill of materials before the
  first container, also with the `manager` profile off, and `installation-images` lists
  it for the bill of materials. It is pulled through `PAPAIA_IMAGE_MIRROR` with the same
  digest. With a published Keycloak port or another identity provider nothing changes.
- `start` (and `upgrade` and `restore`, which start through it) ends with exit code 3, the
  cause and the retry command, and without `start complete.`, when `keycloak-role-sync`,
  the chat role of papaia-replay or the module keys of the model gateway could not be set
  up, or when an add-on with a new model key could not be started again (it is named);
  the containers keep running and the other steps still run. A distributed `start`
  fails the same way when the role sync fails on Keycloak's node. A failed
  `npm-provision` stays a warning.

### Address range of the networks

- `setup --subnet-pool=CIDR` (`PAPAIA_SUBNET_POOL`, with `--subnet-block=24..28` and
  `--no-subnet-pool`) places every network of the core and of the active add-ons in an
  operator-given private IPv4 range, in blocks of a fixed order that stay the same from
  start to start (ADR 0032). `setup` and `start` refuse a pool that overlaps a Docker
  network of another stack and name it; `doctor network` reports a network of the
  installation outside the pool as `fail`. An add-on network that declares its own range
  keeps it and is not reported; the render refuses such a range when it overlaps a block
  of the pool. With a pool the mail relay accepts mail from the pool only, unless
  `SMTP_RELAY_ALLOWED_CLIENTS` is set (in `infra/smtp-relay/.env` or the root `.env`), and
  an internal egress target inside the pool is refused. Without the option nothing
  changes.

### Image check covers the images the installation runs

- `start` with `PAPAIA_IMAGE_MIRROR` on a single host no longer checks or starts the
  link gateway: the mirror override names only the services of the core's Compose
  project (`src/docker-compose.yml` and the files it includes). On a node of a
  distributed installation the gateway gets its mirrored image through the node's
  gateway override.
- Stage 0 of `upgrade` on a single host checks the images the installation runs after
  the upgrade (installed `COMPOSE_PROFILES`, accelerator variants, mirror, active
  add-ons) against the target's bill of materials, instead of every image the target
  pins (`image-verify --as-installed`). A distributed installation still checks every
  pin of the target; the second phase still checks before its first container.

### Test trust anchor in the pairing step of setup

- `setup` takes `--test-trust-anchor=FILE` on a pre-release core, with the rules of ADR 0030
  (amendment 1). It reaches only the pairing step (`pairing list --digest`, `pairing list`,
  `pairing confirm`) and the module offer after it, the two steps of setup that read the
  bill of materials. A release core refuses the option before reading anything else; a
  banner opens and closes the command and each check writes one `papaia.audit/1` row (event
  `test_trust_anchor_used`). Without the option a candidate with a `test` bill of materials
  still stops setup with exit code 3; the `delivery` path is unchanged.

### Module images published on the release day

- `compat/release-day-images.yaml` lists the module images that are published only
  on the release day (papaia-me, papaia-connect, papaia-manager) with the
  candidate digest the pins name, the module and the source commit of the module
  milestone. The list accepts module images under `ghcr.io/fidonis/` only; own
  images of the core and third-party images cannot be listed.
- `tools/check-image-pins check --mode=candidate` reports a listed image that the
  candidate registry does not serve as a notice (`published only on release day`)
  instead of asking the published registry, and fails when a pin differs from its
  entry or an entry is used by no pin. `--candidate-digests` compares the entries
  with the builds of the module milestones.
- Release mode is unchanged for resolving and fails while the list has an entry,
  so a release is tagged only after every module image is published and re-pinned
  (release gate item 8 in `docs/compatibility.md`).
- The manager candidate is rebuilt from the head of its milestone and re-pinned;
  it is listed until the manager release publishes its image.
- `papaia-lifecycle-init` runs from the core's own image `papaia-lifecycle` (same
  command, user and capabilities) instead of the stock `python:3.12.16-slim-trixie`
  image, whose tag had moved to a build with an open fixable finding in libzstd1; the
  own image carries the fixed package. The profile `lifecycle` needs one image less.
- `postgres:16.16` (`litellm-db`) and `postgres:17.12-alpine3.24` (`papaia-audit-db`)
  are re-pinned to the digests their tags name today (linux/amd64 and linux/arm64).
- `postgres:16.16` (`litellm-db`) is re-pinned again: upstream re-published the tag
  with a rebuilt linux/riscv64 image; the linux/amd64 and linux/arm64 images are unchanged.
  `check-image-pins repin` moves only the pins of the tag it is given when an image is
  pinned with several tags (PostgreSQL 16.16, 17.12 and 18.3), and refuses another tag.

### Mein Bereich and the connection registry on their release candidates

- `me-web` and `prefs` run the image built from papaia-me `releases/0.1.0` (47ebc9e),
  `connect` and `connect-migrate` the one built from papaia-connect
  `releases/0.1.0` (120b4e7); both pinned by the index digest (linux/amd64, linux/arm64)
  and regenerated lists of the variables each image reads, with the source commit.
- `me-web` gets every setting the core owns: `ME_AUDIT_URL` and `ME_AUDIT_CLIENT_DIR`
  (the source certificate of `papaia-me`: `me-web` signs its `papaia.audit/1` rows with
  its key and hands them to `prefs`, which delivers them to `papaia-audit` from the one
  outbox of the source; page "Aktivität" reads from `papaia-audit` over mutual TLS with
  it; `me-web` joins `papaia-audit-ingest-net`), `ME_PREFS_URL`,
  `ME_DEFAULT_TIME_ZONE` (the same setting as `PREFS_DEFAULT_TIME_ZONE`) and `LOG_LEVEL`
  (new `ME_LOG_LEVEL`, default `INFO`). `prefs` gets `PREFS_DISABLED_CHANNELS` (new,
  default empty); `me_profile check` refuses a channel name the store does not know.
- Profile `me` starts again on current Compose releases: the password of `prefs-db` is a
  file secret (`infra/me/secrets/prefs-db-password`, written by `papaia-ctl` from
  `infra/me/.env` before every start) instead of an `environment:` secret, which Compose
  refuses for the read-only service `prefs`.
- New `python -m lib.connect_env generate|check`: `src/infra/connect/service-env.json`
  lists every variable the registry image reads; each is set or kept at the image's
  default with a recorded reason, and `CONNECT_DEV_OWNER_LOGIN` is set nowhere.
- `src/infra/connect/exposes.yaml` takes the storage statement of 120b4e7 (journal
  kept 180 days, categories "Personen" and "Vollmachten"); the data protection package
  (`docs/de/datenschutz/vvt/kern.md`) is regenerated from it.

### Core test suite in parallel shards

- The CI job "Ruff and pytest" ran the whole core suite in one job and hit its 20-minute
  limit on every run since 24 November 2026. The suite now runs as parallel shards
  (`tools/tests/shards.toml`, one job `pytest (<shard>)` each, with a timeout of about
  twice its measured duration and at most 30 minutes); ruff runs once in the job "Ruff".
  "Ruff and pytest" is now the aggregate check and passes only when ruff, the shard check
  and every shard passed, so the branch protection keeps its required check.
- New job "Test shards cover the suite": collects the whole suite and fails when a test is
  in no shard or in two or a shard names a missing file (`tools/tests/shard_check.py`).
- The install steps for Compose, HAProxy and gitleaks moved into the shared action
  `.github/actions/test-tools`, with their checksum checks; each shard installs only what
  its files need.
- Docker live tests take their Compose project names and subnets per session
  (`tools/tests/live_names.py`) instead of fixed defaults, so two runs on one Docker host
  no longer collide; the per-test overrides still apply.
- The secret scan tests planted random values that gitleaks drops about once in 60 runs
  (stop words inside the value, low entropy); the values stay random but are now always
  found.

### Fixed krb5 in the audit image

- `papaia-audit` carries `krb5-libs` `1.22.3-r0` on linux/amd64 and linux/arm64
  (CVE-2026-107364, CVE-2026-112315 to CVE-2026-112323, CVE-2026-118380,
  CVE-2026-119079, CVE-2026-40355, CVE-2026-40356, CVE-2026-71199, CVE-2026-71200).
  A stage on the build platform fetches exactly this version from the Alpine
  repositories of the base and the final stage only copies the result; the base
  digest is unchanged. The image is rebuilt and re-pinned.
- A registry that refuses a request, including the token request of an anonymous
  pull, is reported with the refused URL at the pin's file and line by
  `tools/check-image-pins` instead of stopping the check with a bare HTTP error.

### Fixed OpenSSL in the audit image

- `papaia-audit` carries `libcrypto3` and `libssl3` `3.5.10-r0` on linux/amd64 and
  linux/arm64. The pinned `python:3.12.16-alpine3.24` base still has `3.5.9-r0` with
  CVE-2026-124709 (HIGH: a denial of service in the QUIC server of OpenSSL), fixed from
  `3.5.9-r2` on. The `alpine-fixes` stage installs `3.5.10-r0`, the version the Alpine
  repositories of the base serve, next to `krb5-libs` `1.22.3-r0`, the same way; the base
  digest is unchanged. The image is rebuilt and re-pinned.

### Image scan: findings with a fix block, findings without a fix are reported

- The gate of the core's own images (`tools/scan-images`, workflow "Core images") now
  decides from the fix state of each finding: a CRITICAL or HIGH finding with a fix
  fails, one without a fix passes and is listed in `no-fix.txt` of the `images-report`
  artefact (90 days) and counted per image in the step summary. Before, every CRITICAL
  finding and every HIGH finding without an entry failed, also when no fix existed.
- `security/exceptions.yaml` keeps the rules for the own images (HIGH only, at most 90
  days, countersigned). A third-party image may carry an entry for a finding with a
  fix only when it names the pinned digest and ends at most 14 days after `added`. An
  entry that only covers findings without a fix, an expired entry and a pending
  countersignature fail or waive nothing.
- New self test "Seeded finding without a fix passes"; the seeded fixable fixture now
  holds a critical and a high finding. `docs/compatibility.md` documents the rule, the
  report and the monthly review ("Image scan rule").

### papaia-ctl runs from its own runtime environment

- `papaia-ctl` failed on a host with exactly the documented prerequisites: every `lib.cli`
  command imports the kit (`papaia_kit.erasure`, the erasure journal mirror), which was a
  development dependency only and needs Python 3.12. The kit is now a runtime dependency
  (`tools/pyproject.toml`: `requires-python = ">=3.12"`), and `tools/runtime.lock` pins the
  runtime set (PyYAML, the kit and the kit's dependencies) by hash, exported from
  `tools/uv.lock`; a test keeps it in step with `uv.lock` and `kit.lock`.
- `setup`, `upgrade` and `rollback` build the environment `tools/.runtime/<sha256 of
  runtime.lock>/` with the base interpreter (`python -m venv`, then `pip install
  --require-hashes --no-deps --only-binary=:all:`), after checking the kit wheel against
  `kit.lock`, and switch the link `tools/.runtime/current` only once it imports. Every
  other command runs `tools/.runtime/current/bin/python` by absolute path and stops with
  one line naming `papaia-ctl setup` when the environment, or the base interpreter,
  standard library and shared Python library it runs on, is missing, stale, group- or world-writable, or owned by
  another account than root or the owner of `tools/`. On a checkout without an
  environment, `hostnames`, `doctor` and `restore` build it as `setup` does, so the
  documented fresh installation and the restore after the loss of the host need no
  `setup` first. Every Python step runs isolated (`-I`, `-P`), so a module in the caller's
  working directory never runs instead of the hash-checked code. PATH
  and sudo's `secure_path` no longer decide which Python runs, so `sudo tools/papaia-ctl
  pairing approve` from a second account works without a change to its sudoers rule.
- The upgrade builds the target's environment before the plan runs on it; environments
  are kept by lock, so `rollback` returns to the previous one, and `upgrade --finalize`
  removes those no restore point needs; when the release tag of a restore point is not in
  the checkout, it removes none and warns. New `doctor` check `ctl_runtime`.
- The documented floor is Python 3.12 with the `venv` module (README, `find_python`,
  `pyproject.toml`, nodes); PyYAML is no longer installed by hand. `PAPAIA_PYTHON=/absolute/path`
  names the base interpreter; a name or a relative path is refused. pip reads a mirror
  (`PIP_INDEX_URL`) or a wheel directory (`PIP_FIND_LINKS`) from the environment; hashes
  are required in every case.
### Release version check of a version tag

- A tag `vX.Y.Z` fails before anything is built, signed or published unless `VERSION` is
  exactly `X.Y.Z` (no pre-release part, no build metadata) and the tag is `v` + `VERSION`:
  new job `release-version` of the "Core images" workflow
  (`python -m lib.release_version check --tag <ref>`); every later job needs it. A core
  with a pre-release `VERSION` accepts the test trust anchor, so a tagged release must
  never carry one. The check is item 7 of the release gate in `docs/compatibility.md`.
- ADR 0030 (test trust anchor for pre-release cores) is accepted.

### Fixed zstd and zlib in the Debian-based core images

- `papaia-egress`, `papaia-lifecycle`, `papaia-replay`, `papaia-people`,
  `papaia-chat-relay` and `papaia-docker-gate` carry `libzstd1` `1.5.7+dfsg-1+deb13u1`
  (CVE-2026-124851) and `zlib1g` `1:1.3.dfsg+really1.3.1-1+deb13u1` (CVE-2026-85091) on
  linux/amd64 and linux/arm64. A stage on the build platform fetches exactly these
  versions from the Debian archive of the base and the final stage only copies the
  result; the base digest is unchanged. The six images are rebuilt and re-pinned.

### Final kit 0.1.0

- The core vendors the final kit 0.1.0, the release build of kit commit `b0d9d81`
  (`tools/vendor/papaia-kit/0.1.0/`, `tools/kit.lock`, `tools/pyproject.toml`,
  `tools/uv.lock`); the kit folded its earlier local cuts into this release. The register
  and schema snapshots name the final commit; the login theme resources are unchanged.
- `compat/suite-kit.yaml` names the kit build of every repo with a kit (`kit_build`:
  version, commit, wheel sha256) and the kit's commit, since the version alone does not
  tell two builds of 0.1.0 apart. The MCP servers vendor no kit; their entries carry
  neither `kit` nor `kit_build`.

### Data class of every model route

- Every alias of the model gateway carries the highest data class its route may receive
  (`model_info.papaia_max_class` from the overlay, else `PAPAIA_MODEL_MAX_CLASS` in the root
  `.env`, else `internal`). A value outside the kit scale stops the render; a value from a
  repository, profile or add-on layer is dropped and reported; a hosted test model is capped
  at `internal`; an alias with several deployments or fallbacks gets the lowest class it can
  reach.
- The render writes `ai/litellm/model-routes.json` (alias to class, no key), mounted
  read-only into the gateway; each changed class is one `config_changed` audit row.
- The platform catalog fills its `models` block with every alias (`alias`, `features`,
  `context`, `max_class`, `test_backend`).
- A module need's `max_class` must be a class of the kit scale; module keys store the
  declared classes (`metadata.papaia_need_classes`) and are replaced when they change.
- `papaia-ctl addon start` and the new check `doctor model_gateway_classes` report a need
  above the class of its route; `doctor` fails when the route file is missing or differs.

### Refusal above the route class at the model gateway

- New pre-call hook `papaia_class_guard`, registered right after the halt hook: every model
  call made with a module key is judged before any backend call. The request class is the
  header `x-papaia-data-class`, else the module's declared class for the alias, else the
  highest class; a request above the route class or above the declared class is refused
  with `403 class_exceeded`, a malformed header with `400 invalid_data_class`, and every
  module call with `503 route_class_unknown` while the route file is missing, unreadable or
  lacks the alias. The platform halt still refuses first; the master key is not judged.
- Refusals carry `x-papaia-error-code` and `x-papaia-correlation-id`, and each is one
  `papaia.audit/1` row (writer `litellm/class-guard`, no content, no key) in the gateway's
  own outbox `audit/outbox/litellm.jsonl` (counter `litellm.seq`), made by the render and
  mounted read-write into the gateway alone.
- Module keys are made with a route list (`allowed_routes`): chat completions, embeddings
  and the model listing; every other gateway route answers `403`. Keys made without it are
  replaced at the next start.

### Decision: data class of a model route

- ADR 0031 decides that every model route carries the highest data class it may receive
  (from the overlay, else `PAPAIA_MODEL_MAX_CLASS`, else `internal`; a hosted test model
  never above `internal`), that the platform catalog publishes it in its `models` block, and
  that the model gateway refuses a module request above the route or above the module's
  declared class before any backend call (`403 class_exceeded`, `400 invalid_data_class`,
  `503 route_class_unknown` when route data is missing), with one audit row per refusal.
  Module keys reach only the model call routes the gateway judges; keys made before the
  check are replaced at the next start. Route classes and the gateway check are not
  implemented yet.

### Decision: tool servers outside the suite in the chat

- ADR 0029 decides how a tool server outside the suite (`trust: addon`) reaches the chat:
  only through a core relay, `papaia-chat-relay`, that exchanges the chat token for a token
  with exactly the add-on's audience, after a per-add-on opt-in of the operator (off by
  default, a second host account for writes and under the four-eyes setting). The add-on
  never receives the shared chat token; opt-in, revoke and every relayed call are audited.

### Opt-in of a tool server outside the suite for the chat

- `papaia-ctl addon chat allow|revoke|list`: the operator allows an installed add-on outside
  the suite (one tool server for persons, at least one tool) for the chat. A module of the
  suite, an unknown name, an add-on that attaches `librechat` and an audience that exchanges
  tokens are refused. `allow` shows audience, tools, effects and the data class cap and asks;
  without a terminal `--approve=<audience>` names what was shown, `-y` is refused. A write
  opt-in, and every opt-in under the four-eyes setting, waits for a second host account.
  The opt-in is the pairing `papaia-chat-relay` → `<audience>` in `security/pairings.yaml`;
  `pairing approve`, `pairing revoke` and the bill of materials refuse that client.
- A confirmed opt-in of a running add-on whose declared effects still match is written to
  the relay's list `chat-relay/servers.json` and gets a chat entry named after its audience
  that points to `http://papaia-chat-relay:8080/servers/<audience>/mcp`, its description
  ending with the data class cap. No audience mapper of the add-on goes on `librechat`; the
  catalog entry keeps `trust: addon`. Revoke, uninstall and stop take it off the list at
  once.
- One `papaia.audit/1` row of `papaia-ctl/chat-relay` per decision and refusal
  (`chat_relay.allow`, `chat_relay.approve`, `chat_relay.revoke`) and per write of the list
  (`chat_relay.list_write`).

### Chat relay for tool servers outside the suite

- New core service `papaia-chat-relay` (profile `librechat`, own image
  `ghcr.io/fidonis/papaia-chat-relay`): the chat calls a tool server outside the suite at
  `/servers/<audience>/mcp`; the relay checks the person's chat token, checks the tool and
  its arguments against its list of allowed servers, exchanges the token at the identity
  provider for a token with exactly the add-on's audience (RFC 8693, `private_key_jwt`) and
  forwards the call with it. The add-on never receives the chat token. `tools/list` is
  answered from the list; every method other than the tool methods is refused. Limits:
  1 MiB request, 8 MiB answer, 60 s for the whole call however slowly the add-on sends,
  60 calls per minute per person and add-on, 128 requests at a time (503 `busy`); no retry,
  no fallback. One `papaia.audit/1` row per request on the container's stdout.
- `papaia-ctl realm sync` manages the client `papaia-chat-relay` while at least one opt-in
  pairing is confirmed: token exchange only, no refresh token, `fullScopeAllowed: false`,
  the client policy `chat-relay` (subject token from `librechat` only), the audience mapper
  on `librechat`; the client is deleted when the last opt-in goes. A pairing of the relay
  with a suite server, a core audience or an add-on that attaches the chat stops the sync.
- `papaia-ctl start` makes the relay's key under `security/chat-relay/` and the folder of
  its list `chat-relay/`.
- The core vendors papaia-kit 0.1.2, which registers the relay's audience, client and
  scope.

### Mein Bereich at the connection registry

- With the profiles `me` and `connect` both on, `me-web` gets a client certificate of
  the platform PKI next to its server certificate. A core `pki.yaml` may tie a client
  certificate to further profiles (`client.with_profiles`).
- New generated override `docker-compose.me-connect.override.yml`: `me-web` joins
  `papaia-connect-net` only while both profiles run on the host, with its certificate
  directory read-only and the paths `ME_CONNECT_CA_FILE`, `ME_CONNECT_CERT_FILE` and
  `ME_CONNECT_KEY_FILE` (listed under `with_profiles` in `src/infra/me/service-env.json`).
  The registry's `CONNECT_PERSON_CLIENTS` gets `papaia-me` while `me` is on, and keeps
  the operator's value. Each change of the override is one `papaia.audit/1` row.
- `me-web` is no longer on `papaia-connect-net` in the base compose file.
- The pairing `papaia-me` -> `papaia-connect` may hold the effects `r` and `d` only;
  the realm sync refuses any other effect for it. It is approved by a second host account.

### Test trust anchor for pre-release cores

- `start`, `upgrade`, `pairing list`, `pairing confirm` and `suite verify` take
  `--test-trust-anchor=FILE` on a pre-release core: for that one command a bill of materials
  of scope `test` signed with the key in FILE is accepted, and images are checked against
  that key. A release core refuses the option before reading anything else; the `delivery`
  path and the pinned `compat/release-key.pub` are unchanged. A banner opens and closes the
  command, and every use writes one `papaia.audit/1` row (event `test_trust_anchor_used`).
  No environment variable or configuration entry enables it (ADR 0030).

### Information and erasure in chat, model gateway and identity provider

- `papaia-ctl person run` now covers the core services: the chat by the person's `sub`
  (a login of the chat database made for the one call and dropped after it), the model
  gateway's usage by `sub`, chat account or mail, and the identity provider's account,
  groups, roles, consents and sign-in events through `svc-papaia-lifecycle`, whose purpose
  now names this; no further account gets `manage-users`.
- An erasure disables the account and ends its sessions first and deletes it last; when a
  step fails the account stays disabled and the request ends `partial`. The core writes the
  journal entries `core-chat` and `model-gateway`, and reconciles afterwards: every place
  that still names the person by `sub`, chat account or mail is listed with its count and
  makes the request `partial`; every core row without a path is named `not checked`. A
  failed deactivation erases nothing; without the `lifecycle` profile the output notes
  that the account was not disabled first.
- The gateway's erase removes the end-user records only. Its per-request usage rows and
  daily sums under the chat account id, and the container logs of chat and gateway, are
  listed as not included with their retention; the proof says `not erased
  model-gateway/usage_rows`.
- New `doctor model_gateway_content`: `fail` when the model gateway would keep request or
  response content.

### German operator handbook

- `docs/de/betrieb/handbuch.md` is the entry of the German operator handbook. New chapters:
  size profiles with the default model and the share of each core profile and module
  (`groesse.md`), the communication matrix and the egress list (`netz.md`), the module
  dependency matrix with adding and removing modules (`module.md`), restart and long-run
  behaviour (`neustart-und-dauerlauf.md`), the troubleshooting guide S-1 to S-10 that
  `doctor` and the start gate cite (`stoerungen.md`), hypervisor snapshots and copies outside
  the house (`sicherung.md`). The data subject request names the identity check, the deadline
  and the list of erasure proofs.
- `tools/tests/test_operator_handbook_de.py` holds the handbook to the repository: profile
  values, counts per core profile, the rows of `security/comm-matrix.yaml`, the cited guide
  sections and every `papaia-ctl` command and `doctor` check it names (read from
  `papaia-ctl help`). With `PAPAIA_HANDBOOK_ADDONS` it also compares the module rows with the
  add-on manifests and Compose files.

### Sign-in addresses of add-on clients (add-on contract generation 18)

- New optional manifest key `client_addresses`: for a confidential client it owns in the
  names register, an add-on names the redirect paths, post-logout paths, back-channel logout
  path and web origin on one of its own interfaces (`integration.nginx`). The realm sync sets
  exactly these addresses on the host the installation gives that interface (scheme and port
  of the edge) and removes the ones the manifest no longer declares; the hardening step keeps
  them. An add-on such as Flow no longer needs an administrator to enter its addresses by
  hand (ADR 0028, `docs/client-addresses.md`).
- A client without the key keeps what it has; the realm sync output for manifests without it
  is unchanged. When the declaration goes, or the add-on is removed or disabled, the
  client's addresses go; `addon uninstall` deletes the client with them.
- `compat` refuses, naming the entry: a client of another add-on, a core client, a public,
  bearer-only or exchange-only client, an unknown host key, a path with a wildcard, query,
  fragment, `..`, `//` or percent-encoding, more than 8 redirects. `ADDON_API` `current=18`
  (`min` stays 1); a core below 18 reports the add-on `INCOMPATIBLE` (`client_addresses`).
- Realm hardening now removes a post-logout redirect list by sending it empty, as Keycloak
  keeps an attribute an update leaves out.

### Signing in to Mein Bereich (profile `me`)

- `src/infra/me/exposes.yaml` declares the profile for the realm sync: while `me` is on, it
  plans the sign-in client `papaia-me`, the bearer client of the audience `papaia-prefs` and
  the role `prefs-read` (`realm_sync.CORE_PROFILE_MODULES`); with the profile off, none of them.
- `start` creates `papaia-me` with the generated `ME_OIDC_CLIENT_SECRET` and aligns its secret
  (`keycloak_role_sync.CORE_PROFILE_SIGN_IN`); the client redirects only to
  `<ME_PUBLIC_URL>/auth/callback`.
- The realm sync writes the `azp` allow-list of `prefs`, `security/azp/azp-allowlist.json`,
  from the confirmed and assigned pairings with `papaia-prefs` only (a write pairing after the
  second person's approval), replaced in one step and removed with the profile. It pairs
  `papaia-me` with `papaia-audit` (effect `x`) itself while `audit` is on.
- `setup`, `start` and the add-on commands write the module list of Mein Bereich,
  `personal-settings/registry.yaml`, from the `personal_settings:` sections of the active
  add-ons, and `personal-settings/module-ca/<module>.pem` from the platform PKI. Every write
  is one `papaia.audit/1` row (writer `papaia-ctl/me-area`).
- The README no longer lists the known limit of the profile.

### TLS to the module services under `kritis`

- Under `PAPAIA_SECURITY_PROFILE=kritis` the proxy forwards to Flow, the assistant and
  Me (`me-web`) with https. It checks the certificate against the platform CA under the
  service's name and presents its own client certificate (`src/infra/nginx/pki.yaml`).
  `npm-provision` corrects a host that still forwards in plain HTTP. The host of the main
  address names `me-web` with the same upstream.
- Keycloak calls Me's back-channel logout at `ME_PUBLIC_URL` through the proxy instead of
  `http://me-web:8000`, which listens with TLS of the platform CA only under `kritis`.
- The catalog gives Flow, the assistant and the connection registry https addresses under
  a name their server certificate covers, so Me calls the assistant over TLS.
- `me-web` gets a server certificate (`src/infra/me/pki.yaml`). Under `kritis` the
  override `docker-compose.module-tls.override.yml` lets it listen with TLS and check the
  modules it calls against the platform CA.
- A module service without a server certificate for its name stops the render instead of
  being forwarded in plain text. `standard` is unchanged.

### Restore after the loss of the host

- Every restore point carries an unencrypted `RELEASE` file (core tag, suite, installation
  id); `<target>/latest/` names the newest good point of the whole installation, and
  `restore --restore-point=latest` restores it.
- `restore --from=<target>` names the source; on a host without a setup it restores the whole
  point, checks `.papaia-target` and brings the configuration back. A whole restore stops
  before any change when the checkout is another release and names `git checkout <tag>`.
  `backup key-check` takes `--from` as well; `restore --backup-dir` still works.
- Erasure probe after every restore that starts the modules: each module with deletions
  journaled since the point must have applied its journal in this restore, otherwise the
  restore exits with code 3. One audit row `erasure_probe` and `erasure_probe=` in
  `backup.log`.

### Offered add-on networks (add-on contract generation 17)

- New optional key `network` in a `networks.join_addons` entry: the listed services join the
  internal network the required add-on offers through an `exposes` entry (its
  `address.service` is on it) and never that add-on's `app_network` (ADR 0027,
  `docs/offered-networks.md`). Written to
  `overrides/addons/docker-compose.<name>-offer-<target>.override.yml`.
- `ADDON_API` `current=17` (`min` stays 1); the generation table, `GENERATION_FEATURES`
  (`networks.join_addons.network`), the contract snapshot and the suite matrix carry it.
- The compatibility check refuses, naming the entry, an unknown field, a network not scoped
  to the target, a core network, a network the target does not create with
  `internal: true` or has no `exposes` address on, the target's app, egress or isolated
  network, and a manifest whose `requires.addon_api` names a generation below 17 (an older
  core would otherwise join the app network). `--force` does not let these through.
- An optional target that is not installed or not active is skipped with a warning naming
  target and network; the consumer starts. A missing offered network at `addon start` is
  left out with a warning instead of a failed start; `doctor addon_compat` reports it.
- Entries without the key render byte-identical to before.

### Isolated add-on networks (add-on contract generation 16)

- New manifest key `networks.isolated: [{network, attach: [litellm]}]`: internal networks of
  an add-on that the core joins with LiteLLM and nothing else, so a service that reads
  foreign content shares a network with the model gateway alone (ADR 0026,
  `docs/isolated-networks.md`).
- `ADDON_API` `current=16` (`min` stays 1); the generation table, `GENERATION_FEATURES`,
  the contract snapshot and the suite matrix (`compat/suite.yaml`) carry it.
- The compatibility check and the override render refuse, naming the entry, a service other
  than `litellm` (`ISOLATED_ATTACHABLE`), an empty `attach`, a network that the add-on's
  compose file does not create with `internal: true`, the add-on's own `app_network` or
  egress network, a duplicate entry, a core or Docker network, and a name not scoped to the
  add-on; the render also refuses a network another add-on declares. A core below
  generation 16 reports such an add-on `INCOMPATIBLE`.
- `addon install`, `start`, `upgrade`, `rollback`, `check` and `list` pass the add-on's
  directory to the check, so its compose file is read. Overrides of add-ons without the key
  are byte-identical.

### Diagnostics: causes, logs, support bundle and metrics

- `papaia-ctl doctor` names the cause of every failing check in one German sentence with the
  section of the troubleshooting guide (`siehe Handbuch §S-n`), also as `causes` in `--json`.
  New checks `model_gateway`, `model_ready`, `halt` and `realm`; an unreachable mail server is
  now `fail`.
- New commands `papaia-ctl logs`, `papaia-ctl support-bundle` and `papaia-ctl metrics`.
- Every core service rotates its log (json-file, 5 x 10 MiB); active add-ons get the same
  through a generated override.
### Edge refuses platform writes from Studio app hosts

- Every proxy host of the bundled proxy refuses a request other than `GET`, `HEAD` or
  `OPTIONS` whose `Origin` is a Studio app host (`apps.<domain>`, `INGRESS_APP_DOMAIN`, or a
  host below one of them) with `403` and `X-Papaia-Error: app_origin_refused`, and writes one
  `papaia.audit/1` line (`protected_host_denied`, writer `papaia-edge`) to
  `infra/nginx/nginx-data/logs/papaia-audit.log`. `npm-provision` installs the rule into the
  proxy manager's `http_top.conf` and `server_proxy.conf`, tests the configuration and rolls
  it back when the proxy refuses it.
- New `doctor edge_app_origin`: the refusal is in place, and no platform cookie (identity
  provider, forward-auth proxies, modules, read as an anonymous browser) carries a `Domain`
  that covers an app host.

### Kit 0.1.0 in the core tools

- The core tools vendor papaia-kit 0.1.0, the kit's first public release (MIT): wheel and
  source tarball under `tools/vendor/papaia-kit/0.1.0/`, pinned in `tools/kit.lock` and
  `tools/uv.lock`. The contract schemas are byte-identical to those of the previous kit;
  the schema snapshot and the naming register snapshot now name kit 0.1.0.
- `tools/kit_snapshot.py` writes and checks the schema and naming register snapshots from
  the vendored kit; CI fails when they differ.
- Suite bill of materials: optional per-repo field `kit` (`version`, `renders_ui`) in the
  kit's own shape; `papaia-ctl suite verify` validates it. `compat/suite-kit.yaml` holds
  the kit versions of the candidate suite, and CI runs the kit's `pk-check bom` over it.
- License document (`docs/de/betrieb/lizenz-und-bezug.md`): Studio and the kit are listed
  under MIT without a NOTICE remark; the Studio row names the license files in its images.
  A test checks that the kit row, the kit entry of `THIRD_PARTY_LICENSES.md` and the
  vendored wheel agree on license and version.

### Permission report built by papaia-audit

- papaia-audit builds the permission report: `POST /v1/access-reports/build` with
  `{"by", "format"}` for a person with `papaia-auditor` (token exchange by
  `papaia-manager`). `papaia-ctl report permissions` calls it and no longer signs in as the
  Keycloak administrator.
- **Removed:** `POST /v1/access-reports` (release of a report built on the host). A client
  that still calls it gets `404`.
- New core account `svc-papaia-audit-report` (profile `audit`) with `realm-management`
  `view-users` only, the internal network `papaia-audit-idp-net` between papaia-audit and
  Keycloak (row K-21), and the inputs file `infra/audit/service/access-report-inputs.json`
  written by `papaia-ctl realm sync`. Run `papaia-ctl realm sync` after the upgrade before
  the first report.

### Upgrade notice: installations with Paperless

This is the first release that puts the gate `paperless-gate` in front of Paperless.
Copy this notice into the release notes of the release.

- **Who is affected.** Installations up to 1.9.x that run the Paperless add-on.
- **Effect.** In those installations, Paperless could accept a request that did not come
  through the platform's sign-in as a request of a signed-in person. Documents could then
  be read or changed under another person's name.
- **Remedy.** Install this upgrade soon: the core release and the Paperless add-on from
  papaia-addons 1.4.0 or later, both together. The add-on releases before papaia-addons
  1.4.0 do not have the gate, and that includes Paperless add-on version 2.0.0: an
  installation on 2.0.0 is affected. After the upgrade, Paperless answers only requests
  that come through the platform's proxy or its MCP server, and the person's name is
  accepted only for accounts the platform knows.
  1. `tools/papaia-ctl upgrade --identity=<file>` moves the core; its setup step
     creates the proxy's own secret for the gate.
  2. `tools/papaia-ctl addon upgrade paperless --path=<directory of the add-on from
     papaia-addons 1.4.0 or later>` moves the add-on. `addon install`, `addon upgrade`
     and `addon rollback` refuse a Paperless add-on whose `docker-compose.yml` has no
     service `paperless-gate`.
  3. Check that the gate runs: `docker ps --filter name=paperless-gate --format
     '{{.Names}} {{.Status}}'` must list one running container. If it lists none, the
     installation is still affected.
  4. `tools/papaia-ctl doctor` must end with exit 0.
- **Until the upgrade is installed**, keep the Paperless add-on stopped
  (`tools/papaia-ctl addon stop paperless`) if it can be reached from anywhere but the
  platform's proxy.
- **Release check.** `setup` offers Paperless only when the signed bill of materials of
  the release lists the gate (`component: paperless-gate`); a release without it does
  not offer Paperless at all.

### Changed

- Mail relay: every mail leaves `smtp-relay` with one sender, the name of the
  installation (`name` in `overlay/platform/branding.yaml`) and the configured address;
  a `Sender` header is dropped. `--smtp-from-name` is accepted only when it repeats that
  name, and setup no longer asks for a sender name. A mail with an attachment or a part
  that is not text, HTML or an image is refused with `550 5.7.1`.

### Removed

Descriptions replaced by `exposes:` in this release (no parallel operation):

- The hand-written LibreChat fragment and the `librechat` audience mapper of a tool
  server declared in `exposes:` with `kind: mcp` and `trust: platform`: the core
  generates both from the platform catalog. A `client_mappers.librechat` export for
  such an audience is no longer a manual step with the bundled Keycloak. A fragment an
  add-on still ships is kept for that add-on until the add-on drops it.
- Free tool names in `knowledge.sources[].access[].key_tools` of a module that declares
  `exposes`: they must be operation names of its `exposes`; `addon check` refuses others.

### Fixed

- `papaia-chat-relay` is pinned again to the digest its source builds to
  (`sha256:28cc8410…`, two clean builds give the same digest); the compose file still
  pinned a build from before the last change to `src/infra/chat-relay/`, so an
  installation ran an image that did not match its source and the own-images check
  failed. No other pin changes.
- `papaia-ctl rollback` is no longer refused on a busy host with "has no 'rollback'
  command" for a release that has the command: the check read the release's
  `tools/lib/sh/upgrade.sh` through a pipe into `grep -q`, and under `pipefail` the early
  end of `grep` could fail the check. The output is now read first, then matched. A
  release whose upgrade script cannot be read gets its own error with git's message; a
  release without the command is refused as before.
- The Keycloak certificate check reads the output of `openssl x509 -text` before it
  matches, so a current certificate is no longer issued again on a busy host. An
  unreadable certificate is still issued again.
- A static test fails when a pipeline in `tools/papaia-ctl` or `tools/lib` ends in a
  reader that stops early (`grep -q`, `grep -m`, `grep -l`, `head`, `sed -n '…q'`).

## [1.9.0] - 2026-11-20

### 🚀 Features

- feat: switch the knowledge map like the other optional modules (#410) @marko-boehm
- feat: knowledge map as an optional core profile with inventory and governance checks (#394) @WilhelmSebastian
- feat(localai): manage the native localai through launchd (#389) @fwahl711
- feat(localai): run localai natively on apple silicon macs (#388) @fwahl711
- feat(librechat): add a command to clear a user's chat history (#375) @fwahl711
- feat(localai): register the local models in litellm and authenticate with an api key (#373) @fwahl711
- feat: add local voice (stt and tts) as an optional core profile (#393) @WilhelmSebastian
- feat(ctl): pull images quietly when stderr is not a terminal (#374) @fwahl711
- feat(keycloak): create add-on clients and their secrets automatically (#334) @fwahl711
- feat(librechat): let add-ons provide agents and prompts (#321) @fwahl711
- feat(addon): add add-on defined maintenance actions and addon run (#319) @fwahl711
- feat(addon): fill an env prompt from a value another add-on exports (#317) @fwahl711
- feat(addon): let selected services join a required add-on's network (#315) @fwahl711
- feat(addon): let an add-on require other add-ons (#312) @fwahl711
- feat(setup): support papaia-manager on docker desktop for macos (#299) @fwahl711

### 🐛 Bug Fixes

- fix(mcp-firecrawl): serve on node port 3000 after the image dropped nginx (#425) @marko-boehm
- fix(keycloak): disable hsts while plain-http services share the auth hostname (#377) @WilhelmSebastian
- fix(uninstall): delete root-owned data in the config dir through a container (#371) @fwahl711
- fix(librechat): bump mongo to 8.3.17 for Linux >= 6.19 (#385) @WilhelmSebastian
- fix(addon): describe a managed client's secret as generated in the checklist and plan (#384) @fwahl711
- fix(librechat): keep an operator agent while its file fails and drop all its acl entries (#383) @fwahl711
- fix(librechat): derive mcp tool keys for provisioned agents with an empty tools list (#376) @WilhelmSebastian
- fix(addon): check dependents when install re-points an installed add-on (#370) @fwahl711
- fix(setup): apply the stored auth_host rules to the interactive prompt (#342) @fwahl711
- fix(certs): keep the local ca key private and limit what the ca can sign (#355) @fwahl711
- fix(librechat): share provisioned agents and clean up their old documents (#360) @fwahl711
- fix(keycloak): verify the host_ip connection as strictly as the default (#344) @fwahl711
- fix(librechat): store provisioned agents under an agent_ id (#309) @fwahl711

### 📖 Documentation

- docs: lift the experimental flag off the distributed mode (#387) @WilhelmSebastian
- docs(distributed): close validation-runbook gaps found in #262 (#386) @WilhelmSebastian
- docs: describe how to replace an older local ca (#379) @fwahl711
- docs: update five image versions in the third-party licenses (#357) @fwahl711

### 🧹 Maintenance

- chore: bump papaia-manager to 1.7.0 (#426) @marko-boehm
- chore(rag): bump qdrant-mcp-rbac to 0.4.2 (#397) @fwahl711
- test(golden): record the compose output after the latest image bumps (#390) @marko-boehm
- chore(deps): bump firecrawl/firecrawl-mcp-server from `77f1a6f` to `d9015c8` in /src/ai/mcp-firecrawl (#364) @dependabot
- chore(deps): bump localai/localai from v4.7.1 to v4.12.1 in /src/ai/localai (#363) @dependabot
- chore(deps): bump prom/prometheus from v3.15.1 to v3.16.0 in /src/ai/litellm (#362) @dependabot
- chore(deps): bump firecrawl/firecrawl from 2.11.703 to 2.11.705 in /src/services/firecrawl in the compose-patch group across 1 directory (#361) @dependabot
- test(golden): record the compose output after the image bumps (#351) @marko-boehm
- chore(deps): bump prom/prometheus from v3.13.1 to v3.15.1 in /src/ai/litellm (#349) @dependabot
- chore(deps): bump librechat-ai/librechat-rag-api-dev-lite from v0.8.0 to v0.9.0 in /src/ai/librechat (#347) @dependabot
- chore(deps): bump mongo from 8.0.20 to 8.3.13 in /src/ai/librechat (#346) @dependabot
- chore(deps): bump the compose-patch group across 4 directories with 3 updates (#345) @dependabot
- chore(litellm): bump proxy image to v1.108.3 (#352) @marko-boehm

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.8.0...v1.9.0

## [1.8.0] - 2026-11-07

### 🚀 Features

- feat(addon): let a manifest add steps to the install checklist (#278) @fwahl711
- feat(topology): run an installation on several nodes (#267) @fwahl711
- feat(keycloak): brand the login page for logins started by papaia services (#261) @marko-boehm
- feat(addon): add upgrade, rollback and list verbs (#253) @marko-boehm
- feat(backup): back up part of the installation with --only (#252) @marko-boehm

### 🐛 Bug Fixes

- fix(setup): keep the stored AUTH_HOST when --auth-host is not given (#257) @WilhelmSebastian
- fix(keycloak): reach the published port on HOST_IP in keycloak-role-sync (#258) @WilhelmSebastian
- fix(ctl): find any python3.x on path and fix the macos install hints (#328) @fwahl711
- fix(topology): refuse a config dir that does not keep file modes (#274) @fwahl711
- fix(mcp-firecrawl): run the amd64-only image emulated on arm64 hosts (#294) @fwahl711
- fix(setup): default papaia-manager to off on macos (#295) @fwahl711
- fix(certs): issue a keycloak certificate that macos accepts (#293) @fwahl711
- fix(ctl): expand empty arrays safely under bash 3.2 (#291) @fwahl711
- fix(ctl): reject python older than 3.10 in the preflight (#292) @fwahl711
- fix(lifecycle): recreate containers on docker desktop (#276) @fwahl711
- fix(oauth2-proxy): keep the csrf nonce per login request (#275) @fwahl711
- fix(backup): let a whole-stack restore through target validation (#259) @WilhelmSebastian

### 📖 Documentation

- docs: list haproxy in the third-party licenses (#339) @marko-boehm
- docs: add an opt-in guide for parallel search mcp in librechat (#297) @fwahl711
- docs: document macos prerequisites and limitations (#296) @fwahl711
- docs: add a code of conduct (#277) @fwahl711

### 🧹 Maintenance

- chore: bump qdrant-mcp-rbac to 0.4.1 (#340) @marko-boehm
- chore: bump papaia-manager to 1.6.0, qdrant-ingest to 1.0.1 and jina-reranker-api to 0.1.3 (#337) @marko-boehm
- ci: scan the compose images for known vulnerabilities (#280) @fwahl711
- ci: propose compose image updates (#281) @fwahl711
- ci: run ruff and pytest on every pull request (#279) @fwahl711

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.7.0...v1.8.0

## [1.7.0] - 2026-10-24

### 🚀 Features

- feat: list the bundled component versions with papaia-ctl addon components (#247) @marko-boehm

### 🐛 Bug Fixes

- fix(addon): address an add-on without compose file by project name (#245) @marko-boehm

### 🧹 Maintenance

- chore: bump papaia-manager to 1.5.0 (#248) @marko-boehm

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.6.0...v1.7.0

## [1.6.0] - 2026-10-19

### 🚀 Features

- feat(modules): preview overlays and delete a module's data or settings (#239) @marko-boehm
- feat(smtp): add an optional smtp-relay profile (#233) @marko-boehm
- feat: give papaia-admin keycloak's user and role administration rights (#231) @marko-boehm

### 🐛 Bug Fixes

- fix(keycloak): reach keycloak from the role sync inside a container (#236) @marko-boehm

### 🧹 Maintenance

- chore: bump papaia-manager to 1.4.0 (#241) @marko-boehm
- chore: bump qdrant-mcp-rbac to 0.4.0 (#240) @marko-boehm

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.5.0...v1.6.0

## [1.5.0] - 2026-10-10

### 🚀 Features

- feat(rag): pass the metadata and ACL collection names to both services (#227) @marko-boehm
- feat(setup): install the rag system by default in the wizard (#224) @marko-boehm
- feat(setup): ask for the rag system during setup (#216) @marko-boehm
- feat(rag): add optional rag profile with qdrant, mcp and ingest (#215) @marko-boehm

### 🐛 Bug Fixes

- fix(ctl): parse --config-dir for npm-provision and keycloak-role-sync (#218) @marko-boehm

### 🧹 Maintenance

- chore(librechat): bump librechat to v0.8.8 (#226) @marko-boehm
- refactor(rag): drop the ingester web interface integration (#222) @marko-boehm
- chore: bump papaia-manager to 1.3.0 and qdrant-ingest to 1.0.0 (#220) @marko-boehm

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.4.0...v1.5.0

## [1.4.0] - 2026-10-03

### 🚀 Features

- feat(doctor): read gpu and time_sync from a container and report docker usage (#210) @marko-boehm
- feat(doctor): add memory, cpu, gpu and time sync checks (#208) @marko-boehm
- feat: add status and doctor commands (#206) @marko-boehm

### 🧹 Maintenance

- chore: bump papaia-manager to `1.2.0`

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.3.0...v1.4.0

## [1.3.0] - 2026-09-28

### 🚀 Features

- feat(litellm): ship no default models and make librechat models configurable (#202) @marko-boehm
- feat!: split the shared Keycloak admin role into per-service admin roles (#198) @marko-boehm

### 🐛 Bug Fixes

- fix: add new .env.example variables to the active .env on start (#200) @marko-boehm
- fix(addon): scope the Seam-1 network to the deployment (#194) @marko-boehm
- fix(papaia-ctl): check for PyYAML in preflight and document it (#192) @marko-boehm
- fix(keycloak): generate the bootstrap admin password (#191) @marko-boehm

### 🧹 Maintenance

- chore: bump litellm to v1.100.0 (#196) @marko-boehm
- chore: bump papaia-manager to `1.1.0`

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.2.0...v1.3.0

## [1.2.0] - 2026-09-04

### 🚀 Features

- feat: `papaia-ctl backup-delete --restore-point=ID` — delete specific restore points (the snapshot directory and its `backup.yaml` catalogue entry) for cases the age-based `backup --retention-period-days` is too coarse. `--restore-point` is required, repeatable, and accepts comma-separated values; every id is validated against the catalogue before anything is removed, so one unknown id aborts the whole call. The running stack is not touched; each deletion is recorded in `backup.log`

### 🐛 Bug Fixes

- fix(addon): `addon start <name>` now resolves an add-on's compose overrides in `overrides/addons/` by longest registered-name match instead of a `docker-compose.<name>-*.override.yml` glob, so starting an add-on whose name prefixes another's (e.g. `qdrant` vs. `qdrant-ingest`) no longer pulls in the other add-on's override files and aborts with "neither an image nor a build context specified"
- fix(upgrade): `upgrade` now hands off from phase 1 to phase 2 through `"${BASH:-bash}"` instead of `exec`-ing `tools/papaia-ctl` by path, since the preceding `git checkout <tag>` rewrites that tracked file and made the direct `execve()` fail with exit 126 right after "Moving the checkout to <tag>...". `tools/papaia-ctl` is also now tracked executable (`100755`)

### 🧹 Maintenance

- chore: bump papaia-manager to `1.0.0`

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.1.0...v1.2.0

## [1.1.0] - 2026-09-02

### 🚀 Features

- feat: `papaia-ctl restore --only=SELECTOR[,SELECTOR]` — scoped restore. `module:NAME`, `addon:NAME` or `volume:NAME` selectors limit the teardown and the restart to the units the selection touches; everything outside it keeps serving. Backup manifests gain a v2 form recording `project`, `module`, `services` and `profiles` per artifact (v1 manifests still restore as a whole). Refuses `--restart-clean`, a config-directory selection, or a selection that resolves to the `manager` profile

### 🧹 Maintenance

- chore: bump papaia-manager to `0.6.0`

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v1.0.0...v1.1.0

## [1.0.0] - 2026-08-03

### 🚀 Features

- feat: introduce add-on contract — `papaia-app.yaml` manifest schema, 4 standardised integration seams (network, OIDC, LibreChat-MCP, Ingress)
- feat: full add-on lifecycle in `papaia-ctl` — `addon install`, `addon start`, `addon stop`, `addon remove`, `addon uninstall`
- feat: `papaia-ctl addon check` — pre-upgrade compatibility dry-run against an update candidate (`--target-core=PATH`)
- feat: `ADDON_API` contract-generation window — integer-based compatibility axis independent of the product SemVer (see ADR 0002)
- feat: structural `networks.attach` validation against Core Compose service names
- feat: 3-layer config render (repo base + active add-on fragments + customer overlay)
- feat: per-installation deployment manifest (`deployment.yaml`) as single source of truth for active add-ons and Core profiles
- feat: `papaia-ctl start --addons` / `stop --addons` for full-stack lifecycle including add-ons
- feat: Lean Core — application-specific services removed from Core compose; add-on infrastructure replaces hard-wired service includes
- feat: `papaia-ctl upgrade [--version=X.Y.Z]` — move an installation to a release. Resolves the newest release when no version is given, refuses downgrades, checks active add-ons against the target before anything is touched, takes a restore point, and re-executes itself from the checked-out release so its own render and setup logic applies the change
- feat: release migrations in `tools/migrations/`, run by `upgrade` for every release between the installed and the target version, recorded in `$PAPAIA_CONFIG_DIR/migrations/applied.json` so they never run twice
- feat: `papaia-ctl backup` — hot backup of `PAPAIA_CONFIG_DIR`, all core volumes, and all add-on volumes and data bind mounts into timestamped restore points, with a `backup.yaml` catalogue, `--retention-period-days` pruning, and a result log
- feat: `papaia-ctl restore` — restore a catalogued restore point, with `--list`, `--restore-point`, `--restart-clean` and `--no-restart`. Containers are removed and recreated around the restore, not merely stopped: a stopped container keeps the mount source of every config file it bind-mounts, which the restore replaces
- feat: `PAPAIA_BACKUP_DIR` root variable, settable via `papaia-ctl setup --backup-dir=PATH` and derived as `$PAPAIA_WORKSPACE_DIR/backup`
- feat: `papaia-manager` as an optional core service (profile `manager`) — web UI for the add-on lifecycle plus a dashboard, with native OIDC and role gating via `MANAGER_ADMIN_ROLE` / `MANAGER_USER_ROLE`
- feat: auto-provision Nginx Proxy Manager proxy hosts on start, and `papaia-ctl npm-provision` to run it on demand
- feat: native OIDC for LocalAI, replacing its oauth2-proxy sidecar, gated by the `localai-access` realm role
- feat: select the LocalAI accelerator image variant (CPU / NVIDIA / AMD / Intel / Vulkan) during setup, proposed by a hardware probe of the host

### 🧹 Maintenance

- chore: remove `src/backup-papaia.sh` and `src/restore-papaia.sh`, superseded by the `papaia-ctl` commands
- chore: remove the Homepage service, superseded by papaia-manager, whose dashboard renders from `manager/tiles.yaml`. The add-on contract loses the Homepage seam with it and now has four seams (network, OIDC, LibreChat-MCP, Ingress)
- chore: pin image tags directly in each service's compose file and drop the `*_IMAGE` variables from `src/.env.example`
- chore: bump LocalAI to `v4.7.1`

### 📖 Documentation

- docs: rename and translate architecture specification to `docs/architecture.md` (English)

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v0.8.0...v1.0.0

## [0.8.0] - 2026-06-29

### 🚀 Features

- feat(firecrawl): activate as internal LibreChat scraper (#84)
- feat(mcp-firecrawl): add Firecrawl MCP server to the stack (#86)
- feat(mcp-office-docs): add office-document generation MCP server with minio-backed downloads (#88)
- feat(jinaai): enable jina-reranker-api with env wiring and healthcheck (#89)

### 🧹 Maintenance

- chore: add public-repo hardening files (#78)
- ci(deps): bump hadolint/hadolint-action from 3.1.0 to 3.3.0 (#79)
- ci(deps): bump amannn/action-semantic-pull-request from 5 to 6 (#80)
- ci(deps): bump release-drafter/release-drafter from 6 to 7 (#81)
- ci(deps): bump actions/checkout from 4 to 6 (#82), then from 6 to 7 (#90)
- ci(deps): bump actions/github-script from 7 to 9 (#83)

### 📖 Documentation

- docs: add engineering reference for contributors (#87)

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v0.7.0...v0.8.0

## [0.7.0] - 2026-06-11

### 🚀 Features

- feat: add qdrant-rbac service and LibreChat MCP integration with OIDC token forwarding (#51)
- feat(qdrant-webdav-ingest): add WebDAV → Qdrant ingestion service with MCP interface (#56)
- feat(librechat): optional agents bind-mount from an external directory (#58)
- feat(paperless): make media, export and consume directories configurable (#61)
- feat(paperless): make SSO and login behaviour configurable via .env (#63)
- feat(librechat): optional prompts bind-mount with markdown front matter (#66)
- feat: replace mcp-paperless with oidc-secured paperless-mcp-rbac (#70)

### 🐛 Bug Fixes

- fix(qdrant-rag): consolidate all env vars into root src/.env (#53)
- fix(librechat): defer QdrantRAG MCP init to first per-user call (startup: false) (#54)
- fix: correct qdrant-rbac image name in env example (#72)

### 🛠 Maintenance

- chore: remove doc-rag module from stack (#71)

### 📖 Documentation

- docs: add architecture overview and big-picture diagrams (#59)
- docs: add license and legal documents (#69)
- docs: document v0.7.0 service images in THIRD_PARTY_LICENSES.md (#75, #76)

**Full Changelog**: https://github.com/Fidonis/papaia/compare/v0.6.0...v0.7.0

[Unreleased]: https://github.com/Fidonis/papaia/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Fidonis/papaia/compare/v0.8.0...v1.0.0
[0.8.0]: https://github.com/Fidonis/papaia/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/Fidonis/papaia/compare/v0.6.0...v0.7.0

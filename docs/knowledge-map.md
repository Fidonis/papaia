# Knowledge Map (profile `knowledge-map`)

The knowledge map answers the question every multi-source assistant gets wrong
first: **where** does the requested knowledge live? It is a small, generated
directory of the installation's knowledge sources — what each system covers,
what it explicitly does *not*, who may see it, and which MCP tools reach it —
served to the chat layer by `knowledge-map-mcp` through these tools:

| Tool | Purpose |
|---|---|
| `find_knowledge_source(need, domain?, k?)` | Rank the sources for a distilled information need: match grades, reasoning, access hints, freshness — or a calibrated abstention. |
| `describe_source(source_id)` | One source's full manifest. |
| `list_topics()` | Compact role-trimmed index of all usable sources and agents. |
| `plan_lookup(needs)` | Route the parts of a multi-subject question at once. |
| `find_agent(task)` | Agents to delegate a whole task to. |
| `report_outcome(need, source_id, outcome, better_source_id?)` | Feedback after using a source; feeds the refinement suggestions. |
| `list_candidates(questions?, data_class?)` | Which tool servers may be offered to the person for a data class, ranked by up to three questions. From papaia-knowledge-map 0.4.0 on. |
| `describe_access()`, `check_access(resources, right)` | The standard operations of a tool server for persons: what the person may do, and whether they may read named sources. From papaia-knowledge-map 0.4.0 on. |

The server also offers the resource `knowledge-map://index` (the compact
index for a system prompt), the prompt `navigator` (the working rules), and
the same functions as REST under `/api/v1/` for callers without MCP — always
with a person's access token for the audience `mcp-knowledge-map`, from a
client the map's allow list releases (see [Who may call the map](#who-may-call-the-map)).
Another assistant integrates by exchanging the person's token for that
audience.

Design decisions and their rationale: [ADR 0013](adr/0013-knowledge-map-as-optional-core-profile.md)
(profile) and [ADR 0014](adr/0014-knowledge-manifest-key-and-map-format.md)
(declaration format), [ADR 0015](adr/0015-knowledge-map-inventory-kinds-and-access-paths.md)
(inventory and access paths) and [ADR 0016](adr/0016-knowledge-map-governance-metadata.md)
(governance metadata).

## Enabling

Switch the module on in papaia-manager's Settings > Modules tab, or with
`setup`:

```sh
tools/papaia-ctl setup -y --knowledge-map
tools/papaia-ctl start
```

`setup` adds the profile to `COMPOSE_PROFILES` and generates the module's
secrets (`KM_ADMIN_TOKEN`; `KM_EMBEDDING_API_KEY` is LiteLLM's master key).
Adding the profile to `COMPOSE_PROFILES` by hand is not enough on an
installation that was set up before the module existed: `start` copies only
the module settings that `setup` has written, so the server would start without
its secrets. `start` then renders the map into
`$PAPAIA_CONFIG_DIR/knowledge-map/`, and the `KnowledgeMap` MCP server appears
in LibreChat once LibreChat is recreated (the Modules tab does that; on the
command line `papaia-ctl stop --clean-up --profiles=librechat`, then `start`). The
Keycloak realm template carries the resource-server client `mcp-knowledge-map`
and its audience mapper on the `librechat` client; on an existing realm `start`
creates the client once the profile is on. External OIDC providers need an
equivalent audience claim (see `src/infra/keycloak/README.md`).

The server (papaia-knowledge-map 0.4.0) needs the identity provider at an
**https** issuer (`OIDC_ISSUER`): it refuses to start with a plain http one,
and `setup` warns about it while the profile is on.

papaia-manager (1.7.0 and newer) shows the map on its *AI map* page, for
administrators: the graph, the entries, the findings, a routing test, usage and
refinements, an editor for entries and operator files, and the governance
records with their findings and a facts export (see the
[papaia-manager section of the README](../README.md#papaia-manager)).

## Switching off

`setup --no-knowledge-map` (or the Modules tab) removes the profile and keeps
everything else. Three things can be deleted after that, each on its own
request (in the Modules tab: the switch-off dialog):

| What | Contains | Deleted by |
|---|---|---|
| Data | the routing telemetry volume `knowledge-map-telemetry` (personal data, see below) | `module-purge --data` / "delete the data" |
| Settings | the module's `.env` (secrets are regenerated) and the rendered map | `module-purge --config` / "delete the data and the settings" |
| Operator files | `overlay/knowledge-map/sources.yaml`, `overrides.yaml`, `governance.yaml`, `goldset.yaml`, and the rendered map built from them | `module-purge --operator-files` / the separate "also delete these files" choice, off by default |

The operator files hold the installation's own declarations, governance
records and gold set. Deleting the data or the settings never touches them, so
switching the module on again later brings the map back as it was.

An example navigator agent that routes through the map ships as
`src/ai/knowledge-map/navigator.agent.yaml.example` for the LibreChat agents
seam (`LIBRECHAT_AGENTS_DIR`).

## Where map entries come from

Nothing on the map is hand-maintained in place. Entries are rendered on every
`setup`, `start` and `addon` operation from:

- **Add-ons** — the `knowledge:` key of `papaia-app.yaml` (addon_api 6; the
  schema is in `docs/architecture.md` §6.2).
- **Core modules** — `<module>/knowledge.yaml` (e.g. `src/ai/rag/knowledge.yaml`),
  collected while their profile is active.
- **Collections of the RAG system** — while the profile `rag` is active, every collection
  that the ingest catalog names (`ai/rag/catalog/jobs.yaml`, written by papaia-manager)
  becomes an entry `rag.<collection>` beside `rag.qdrant`: its access path names the
  collection (`via: rag`, `collection`), and its freshness names the jobs that refresh it and
  their schedules. The grants and the data class of a collection are kept in Qdrant, which
  the render does not read. It takes them from a file papaia-manager writes
  ([The collections file](#the-collections-file)): with a current file the entry carries the
  class as `data_class`, is visible to `qdrant-admin` and to the roles that may read the
  collection, and its freshness names the last successful ingest run. Without one an entry
  is visible to `qdrant-admin` only and says no class, until the operator names its roles in
  `overrides.yaml`; a missing `data_class` means unknown, never `internal`. Either way the
  entry only suggests `internal` as governance class; `governance.yaml` decides the
  `handling` the map serves. A collection removed from the catalog leaves the map on the next
  render; a collection whose id would collide with another entry gets none and a render
  warning. An operator declaration in `sources.yaml` with the same id (papaia-manager saves a
  drafted entry for a collection there) is merged: its texts (system, coverage, topics, example
  queries, not covered) win, and `access`, `required_roles`, `data_class` and
  `governance_proposal` stay as the render derives them; a module or add-on declaration with
  the same id wins with a warning. Where the access path of that operator entry names another
  collection than the one now under the id (renamed, replaced, or a second name that gives
  the same id, such as `kb.sales` beside `kb-sales`), the entry stays visible to
  `qdrant-admin` only and says no class. An override of `overrides.yaml` is tied to the id
  alone: remove it when the collection under the id is replaced.
- **Inventory** — every MCP server in the merged LibreChat configuration
  becomes an entry of kind `mcp`, every agent file in `LIBRECHAT_AGENTS_DIR`
  and every agent an add-on ships one of kind `agent`. Two servers or agents
  whose names give the same id (`Docs Hub`, `docs-hub`) get numbered ids
  (`mcp.docs-hub`, `mcp.docs-hub-2`). A server that no declared source reaches is marked
  *undeclared*: the map then knows it exists, so it never claims that
  information is unavailable while such a server is connected.
  Since papaia-knowledge-map 0.3.0 the server takes the connected MCP servers
  from the platform catalog instead (`platform/services.json`, mounted
  read-only): every catalog entry of kind `mcp` becomes an entry
  `mcp.<catalog id>` with its operations, their effects and data classes, and
  a server installed later appears without a change to the map. The rendered
  server entries stay for the render's checks and the management page; the
  server ignores them while the catalog exists.
- **Operator declarations** — `$PAPAIA_CONFIG_DIR/overlay/knowledge-map/sources.yaml`
  in the add-on schema, for the operator's own servers, places without any
  connector and Agent2Agent agents:

  ```yaml
  sources:
    - id: files.protocols
      kind: reference                 # no tool reaches it
      system: "File share"
      coverage: "Signed maintenance protocols, logbooks (PDF)"
      location: "Nextcloud, folder 04_Anlagen"
      topics: [{ id: files.protocols, label: "Maintenance protocols" }]
    - id: agent.partner-stock
      kind: agent
      system: "Supplier stock agent"
      coverage: "Checks stock and delivery dates at the supplier"
      access:
        - { via: a2a, target: "https://partner.example.org/.well-known/agent-card.json",
            skills: [check_stock] }
  ```

- **Operator overrides** — `overlay/knowledge-map/overrides.yaml` augments
  entries (including inventoried ones). An override of a rendered server
  entry (`mcp.<name>`) no longer reaches the server, which takes its servers
  from the catalog; a catalog server is restricted through the sources that
  reach it (see [Access control](#access-control)):

  ```yaml
  sources:
    wiki.main:
      owner: "ops team"
      # Lists REPLACE the declared value: repeat the declared items you want
      # to keep (check manifests/wiki.main.yaml), then add your own.
      not_covered:
        - { what: "customer contacts", instead: crm.main }
  ```

  Overrides merge per entry id on top of the declaration: mappings merge
  key-wise, scalars and lists are replaced wholesale. They cannot create
  entries; an override for an entry that no longer exists is ignored with a
  render warning.

  A replaced list hides what a later release of a module or add-on adds to
  the declared one. So where an override's list lacks a declared item, the
  render reports it once per entry, as the low finding
  `override_omits_declared`, which names the items. Add them to the
  override's list, or keep the list as it is: the finding names the entry and
  a fingerprint for the mapping `accepted_omissions`, beside `sources` (one
  mapping for all entries):

  ```yaml
  accepted_omissions:
    wiki.main: sha256:1a2b3c4d5e6f7a8b   # taken from the finding
  sources:
    wiki.main:
      not_covered:
        - { what: "customer contacts", instead: crm.main }
  ```

  The fingerprint holds one digest per list that lacks an item. The finding
  returns once the declared items of one of these lists change, or the
  override leaves items out of a further list; completing one of the lists
  does not bring the others back. Items are compared by what names them (a
  topic's `id`, the `what` of a "not covered" note, the kind and target of a
  path), so an item edited in place is not reported. `required_roles` is not
  reported, since narrowing it is what such an override is for, and entries of
  the inventory are not checked.

  For the entries of RAG collections (`rag.<collection>`), an own entry in
  `sources.yaml` keeps its texts, while every render sets `access`,
  `required_roles` and the class proposal anew from the ingest catalog and the
  [collections file](#the-collections-file). To open such an entry for more
  roles, name them in `overrides.yaml`.

### The collections file

`$PAPAIA_CONFIG_DIR/platform/rag-collections.json` is the contract between papaia-manager,
which writes it, and the render and `doctor rag`, which read it. A manager release that
writes it does so shortly after its start, then once an hour, and after a change of a
collection's grants or data class on its Collections page. The render records what it took
from the file in `knowledge-map/lints.yaml` (`rag_collections`: the state of the file and,
per collection, class, roles and last run). While the map server runs, the manager queues a
render when classes, roles or the day of a last run differ from that record; a stopped map
is not started, and a render that did not bring the record up to date is tried again after a
day at the earliest. Without the record it queues none. When it cannot write the file after
a change, it deletes the file, so that the map drops the roles taken from it. A later run of
the same day reaches the map with its next render (`setup`, `start`, `addon`), so an entry
may name an earlier run of that day. While the ingester cannot be asked, the manager keeps
the run times it knows.

```json
{
  "format": "papaia.rag-collections/1",
  "generated_at": "2026-12-24T10:00:00Z",
  "collections": [
    {
      "collection": "contracts",
      "data_class": "confidential",
      "read_roles": [
        "legal"
      ],
      "last_success_at": "2026-12-24T02:00:12Z"
    },
    {
      "collection": "handbook",
      "data_class": "internal",
      "read_roles": [],
      "last_success_at": null
    }
  ]
}
```

| Field | |
|---|---|
| `format` | `papaia.rag-collections/1` |
| `generated_at` | when the file was written (RFC 3339 with a time zone); older than 7 days, the file does not count |
| `collections[].collection` | the name of the collection in Qdrant |
| `collections[].data_class` | the class on the platform's scale, `public` to `professional_secret` |
| `collections[].read_roles` | the realm roles with a read or write grant; the map cannot express a grant to a group or a person, so it is left out |
| `collections[].last_success_at` | the end of the last successful ingest run of a job that fills the collection, or `null` |

The manager lists the collections of the integrated Qdrant that a job of the ingest catalog
fills; a name that a job also writes to another connection is left out, because the render
groups the jobs by the name alone. A file the render cannot trust as a whole counts as none: another format, a class
outside the scale, a group or a person among the roles, a collection listed twice, a time in
the future or broken JSON. The render warns and `doctor rag` says so; a missing file is
named by `doctor rag` without a warning.

### Entry kinds and access paths

| kind | What | Found by |
|---|---|---|
| `source` | Where information lives (default) | `find_knowledge_source` |
| `reference` | A place no tool reaches; answers name the `location` | `find_knowledge_source` |
| `mcp` | A connected MCP server (inventory) | only while *undeclared*, as an unverified hint |
| `agent` | A delegation target | `find_agent` |

A source lists every way to reach it under `access`, e.g. the wiki live over
its MCP server and as a snapshot in the vector index — one entry, two paths,
each saying what it is `best_for`; a path may narrow visibility with its own
`required_roles`.

The `target` of an `mcp` or `rag` path names the server. The map server ties
a source to a catalog server only when the path names the server's **catalog
id** (`target: qdrant.collections`), and only then does it check the path's
`key_tools` against the operations the catalog entry declares (a tool the
entry does not declare is dropped) and hide the server from callers who may
not see the source. A declaration may name the catalog id or, as before, the
server's name in the chat: its LibreChat name (`Qdrant`), the audience the
chat names a catalog server after (`flow`) or the one server of the module's
own LibreChat fragment (`papaia Studio`). The render writes the catalog id
into the manifest wherever such a name identifies exactly one catalog entry,
and lists a path it cannot tie to the catalog as `target_not_in_catalog` and
a key tool the entry does not declare as `key_tools_not_in_catalog` in
`lints.yaml`.

### Checks and safety nets

Each render writes `knowledge-map/lints.yaml` with what weakens the map —
undeclared servers, paths to servers that are not connected, paths and key
tools the catalog does not know, dangling references, sources without
negative knowledge or examples, undelimited shared topics, declared items an
override leaves out — plus the governance findings described below, all shown
on the management page.

Map entries are model-facing text, so every string of a declaration or
override is scanned for instruction-injection patterns. The scan is a
heuristic: it catches the common shapes, a reworded instruction can pass,
and ordinary wording can hit. A hit keeps that entry (or that override) off
the map and shows up as an `injection_pattern` finding; it does not stop
`setup`, `start` or an `addon` command. Rephrase the text to bring the
entry back.

A render that would remove more than half of a map with at least four
entries keeps the old manifests (and lists them in the index) and warns.
The next render with the same result confirms the removal — and every
`setup`, `start` and `addon` command renders, so check the warning before
running the next one.

Installing an add-on adds its entries, removing it prunes them — the map
cannot disagree with what is deployed. Each rendered manifest carries a
content hash, its generation time and a 7-day `valid_until`; consumers serve
expired entries **marked as stale**, never silently. MCP servers created
inside LibreChat at runtime are stored in its database, not its
configuration, and stay invisible to the map — keep their creation to
administrators.

## Writing good entries

The map earns its keep through *negative knowledge*. Most routing mistakes
happen between thematically adjacent sources, so for every source answer two
questions:

1. **What should route here?** `coverage`, `topics` (with the synonyms your
   users actually say) and 2–5 `example_queries`.
2. **What must NOT route here, and where does it belong?** `not_covered` with
   an `instead` reference, plus 1–2 `counter_examples`.

When two sources share a topic, either delimit them against each other
(`not_covered`/`source_of_truth_for`) or expect the render to warn — routing
between undelimited twins is guesswork.

## Access control

`required_roles` gates the **visibility of the entry**: trimming happens in
`knowledge-map-mcp` against the caller's validated realm roles before any
ranking or model exposure. The default for a denied caller is `hidden` — the
entry does not exist in any response, because the existence of a source can
itself be sensitive. Sources whose existence is common knowledge can declare
`on_denied: acknowledge` to surface as an explicit "exists, requires role X"
stub instead of a confusing miss.

`required_roles` is a list of role names, on an entry and on an access path, in a
declaration and in `overrides.yaml`. One role name written as text counts as that one role.
The render reports every other value, on the terminal and under `warnings` in `lints.yaml`,
and the entry or path stays restricted: a list keeps the role names it holds, any other
text is read as one role, and a value without a role name gives nobody access; a
`required_roles:` left without a value is such a value. The one exception: left without a
value on an entry of `overrides.yaml`, it changes no roles.

Inventoried entries inherit visibility from what they reach, so a hidden
source cannot leak through them: a server entry that is an access path of
declared sources gets the union of the roles that may use those paths — a
path's own `required_roles` where it names any, otherwise its source's —
and stays `hidden` unless every one of them acknowledges; an
agent entry gets the union over the sources it reaches through its servers.
As soon as one of them is open (no roles), the inventoried entry is open too;
an undeclared server reaches nothing declared and stays open. An explicit
`required_roles` or `on_denied` override on the inventoried entry wins.

The server applies the same rule to the servers of the catalog: a catalog
server inherits the roles of the declared sources whose paths name its
catalog id (see [Entry kinds and access paths](#entry-kinds-and-access-paths)).

Note the scope: the map gates *knowing about* a source. Using it is still
enforced by that source's own MCP server (audience check, its own RBAC) — the
map adds a discovery gate in front, it replaces nothing.

## Who may call the map

`knowledge-map-mcp` checks every request on the MCP path and under `/api/v1/`
with the check chain all servers of the platform share (papaia-kit): the
token's signature and exact issuer, an access token, exactly the audience
`mcp-knowledge-map`, a calling client (`azp`) that the allow list releases for
reading, and a person (a token with a session id; service account tokens are
refused, also when the allow list names their client). Roles come from the
flat `roles` claim only; `scope`, `realm_access` and `resource_access` are
not read. A refusal answers with `application/problem+json` (`PK-AUTH-001`,
401, or `PK-ACCESS-001`, 403) without the reason, and writes one
`papaia.audit/1` row (`result: denied`, never any part of the token) as a
JSON line to the container's standard error; the reason is in the server log.

**The chat.** LibreChat calls the map directly with the person's own token,
like every tool server of the suite
([ADR 0029](adr/0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)).
That token carries the audience of every such server (one audience mapper per
server on the `librechat` client). The map runs with `AUTHZ_TRUST=platform`,
which admits a token with several audiences from the client `librechat`
alone, as long as `mcp-knowledge-map` is one of them; any other caller needs a
token of exactly that audience.

**The allow list.** `papaia-ctl` writes the clients released for the map into
`$PAPAIA_CONFIG_DIR/security/knowledge-map/azp-allowlist.json` (the kit's
format, mounted read-only into the server alone as
`/run/papaia/security/azp-allowlist.json`; the server reads a replaced file
again without a restart and refuses every token while it is missing or
invalid):

```json
{"version": 1, "audiences": {"mcp-knowledge-map": {"librechat": ["read"]}}}
```

- `librechat` with `read`, while the profile `librechat` is on;
- every client of a confirmed pairing with `mcp-knowledge-map` that the realm
  sync assigned, with the pairing's effects (the same rule as for `prefs` of
  Mein Bereich). A pairing becomes assignable once the map's audience is
  served, which it is while the profile is on: the map has an entry in the
  platform catalog (see [In the workplace](#in-the-workplace)). The chain
  holder `papaia-data` is never released: the map configures no upstream
  origin.

`setup` and `start` create the folder and, while there is no list yet, write
the chat client's list before the server starts; the realm sync rewrites it
after the realm is in line and removes it when the profile is off. With an
external identity provider no realm sync runs, so `setup` and `start` keep
the chat client's list themselves. The list is a file of its own, not a
second audience in the list of `prefs`: a server refuses the whole file when
one entry fails its checks, so a shared file would let a fault in one list
lock out both servers.

**Another assistant** (a team assistant, a workflow engine) reaches the map
with the identity of its user, never with a service account: it exchanges the
person's token for the audience `mcp-knowledge-map` (OAuth 2.0 Token Exchange,
a confirmed pairing of its client with `mcp-knowledge-map`). Forwarding a
token of another audience no longer works (see [Upgrading from
papaia-knowledge-map 0.2.0](#upgrading-from-papaia-knowledge-map-020)).

## In the workplace

While the profile is on, the platform catalog (`platform/services.json`) lists the
map as the entry `knowledge-map` (kind `mcp`, audience `mcp-knowledge-map`, identity
`person`, address `http://knowledge-map-mcp:8200/mcp`), declared in
`src/ai/knowledge-map/exposes.yaml`; with the profile off it is not listed. The entry
names each operation of the server with its effect and its highest data class
(`internal`: a lookup receives a need or an id and returns descriptions of sources,
never their content). All lookups are reads; `report_outcome` keeps a report for the
evaluation of the map and is declared with the effect `write`. The entry also
declares `describe_access` and `check_access`, the standard operations of every tool
server for persons; the server offers them, and `list_candidates`, from papaia-knowledge-map
0.4.0 on, the release the core pins. The entry declares no `storage`, so the
routing telemetry the map keeps does not appear in the generated records of processing; see
[Refinement and telemetry](#refinement-and-telemetry).

The workplace reaches the map with the person's token, exchanged for the audience, only
after an administrator released it. Three steps, each by a different role:

1. The operator confirms the pairing of the workplace with the map and starts, so the
   realm follows. The bill of materials of suite 1.16.0 lists the pairing, so it is
   confirmed with the list; `papaia-ctl pairing list` shows its state and the sha256:

       papaia-ctl pairing confirm --approve-pairings=<sha256>
       papaia-ctl start

   To release this pairing alone:

       papaia-ctl pairing approve --client=papaia-work --audience=mcp-knowledge-map --effects=rx
       papaia-ctl start

   The effects are read and check; neither needs a second person. What the server
   enforces today: papaia-knowledge-map 0.4.0 checks every call with the effect `read`
   only (the allow list must release `read` for the client), so any pairing that
   releases `read` also lets the workplace call `report_outcome`, although the entry
   declares it as a write, and `check` is not enforced separately. The effects of the
   pairing decide only what the allow list names and whether a second person is needed
   (`w` and `d` need one).
   `start` renders the exchange scope `aud-mcp-knowledge-map` for the workplace, the
   allow list of the map (see [Who may call the map](#who-may-call-the-map)) and the
   catalog, which then names `papaia-work` as an approved caller of the entry.
2. A workplace administrator approves the server `knowledge-map` and its tools
   (`/admin/integrations`).
3. A person with the realm role `work-user` asks `find_knowledge_source`. The map answers
   with what the roles in the exchanged token allow. That token does not carry every realm
   role of the person, unlike the one of the chat: it has the roles of the workplace, those
   the installed modules name in `visible_for_roles`, `papaia-confirm`, and the roles the
   pairing names. A role that only entries of the map ask for, such as a reader role created
   for one collection, is named with the pairing; otherwise the map answers as if the person
   did not hold it, although the chat shows the entry. The bill of materials names no roles,
   so such a pairing is approved by itself:

       papaia-ctl pairing approve --client=papaia-work --audience=mcp-knowledge-map --effects=rx --roles=<role>,<role>

   A confirmed pairing keeps its roles, also one confirmed with the list: for other roles,
   run `papaia-ctl pairing revoke` and approve it again
   ([ADR 0040](adr/0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)).

The workplace offers `find_knowledge_source` and the map's other tools only while its
knowledge map binding (`WORK_KNOWLEDGE_MAP_BINDING`, [configuration](configuration.md)) is
off, which is the default. With the binding on, the workplace asks the map itself which tool
servers it may offer, and the map's own tools are not offered to the model. In both cases the
map's highest data class applies: a conversation above `internal`, for example (by default) one with an
uploaded file, is not offered the map's tools.

LibreChat keeps its access: the entry's address is the one of the chat fragment, so the
core generates no second server entry and no second audience mapper for the chat, and the
allow list keeps `librechat` with `read`. One thing changes for the chat's defaults: the
catalog now describes the server `KnowledgeMap`, so `chat.default_mcp_servers` treats it as
data class `internal` instead of the class for servers the catalog does not describe
(`professional_secret`), as for every other core server. An operator who names `KnowledgeMap`
there gets it preselected for models whose route takes `internal`, not only for those that
take everything. The map has no TLS listener, unlike the other tool servers for persons,
which sit behind TLS bridges: the workplace reaches it by its service name inside the
stack's network over plain http.

## Upgrading from papaia-knowledge-map 0.2.0

The core pins papaia-knowledge-map 0.4.0. An installation that ran 0.2.0
(core `1.10.0-rc.1` and older with the profile on) needs no step of its own:
`papaia-ctl upgrade` runs `setup`, which

- drops `KM_EXTRA_AUDIENCES` and `KM_ALLOWED_AZP` from `ai/knowledge-map/.env`
  and names each one that held a value: 0.3.0 accepts one audience, and its
  callers come from the allow list. A caller that forwarded a token of
  another audience exchanges it for `mcp-knowledge-map` instead;
- warns while the profile is on and `OIDC_ISSUER` is not https, or
  `KM_OIDC_JWKS_CACHE_TTL` lies outside 30 to 3600 seconds: the server does
  not start with either;
- writes the chat client's allow list and creates the folder of the platform
  catalog, which the server now mounts read-only next to the rendered map.

Operator declarations (`overlay/knowledge-map/sources.yaml`) may keep naming
chat servers; name a catalog id (`papaia-ctl catalog render` writes
`platform/services.json`) where `lints.yaml` reports `target_not_in_catalog`.
Overrides of rendered server entries (`mcp.<name>`) no longer reach the
server.

## Governance metadata

The map is where three facts meet that no single system sees together: how
sensitive a source is, how widely it is visible, and which model tier an
agent or the vector index sends its content to. The operator documents the
first and the model tiers in
`$PAPAIA_CONFIG_DIR/overlay/knowledge-map/governance.yaml` (optional; an
annotated example ships as `src/ai/knowledge-map/governance.yaml.example`);
each render checks the wiring against it. Design and rationale:
[ADR 0016](adr/0016-knowledge-map-governance-metadata.md).

**The map does not enforce.** The findings point at configuration to change;
the map blocks no request, protects no data and changes nothing on its own.
Enforcement lives elsewhere:

- **Data access** — in the target systems. Connect MCP servers with the
  user's token (`{{LIBRECHAT_OPENID_ACCESS_TOKEN}}`), not a shared key, so the
  target system still decides per user.
- **Model use** — in LiteLLM: give each agent its own team or key and restrict
  it to the models (model access groups) its data allows.
- **Free chat** — set `chatMenu: false` on every MCP server that reaches
  confidential data, so it is only usable through agents with a vetted model
  instead of in free chat with any model.

### The file

| Block | Content |
|---|---|
| `sources` | Per entry id (any kind): `owner` (a role, not a person), `classification` (`public` < `internal` < `confidential` < `strictly_confidential`), `personal_data` (`none`, `ordinary`, `special`, `criminal`, `unknown`), optional `data_subjects`, optional `ropa_ref` |
| `models` | Per LiteLLM model name: `tier` (`local`, `eu_hosted`, `third_country_contracted`, `third_country`), optional `role`, optional `operator` (who runs the model: a company or a team, not a person; a record only, no check reads it, and `lints.yaml` repeats it next to `tier`) |
| `policy` | `allowed_tiers` per classification, `personal_data_tiers` for special and criminal data, `broad_roles` (roles that mean "practically everyone", default `[user]`), `embedding_model` (default `nomic-embed-text`) |
| `exceptions` | Accepted risk: `finding`, `subject`, `expires` (required), optional `reason`, `accepted_by_role` and `risk_ref` (a pointer into your risk register or wiki) |

Purposes, retention, review dates and similar records belong in the tools
that already keep them (records of processing, risk register, wiki);
`ropa_ref` and `risk_ref` link there. Unknown keys are ignored with a low
finding; a malformed value refuses the render.

Evaluation is fail-closed. For the checks, an entry the operator has not
classified counts as its add-on's proposal, but never below `internal` (an
add-on cannot declare itself public); without a proposal it counts as
`confidential`. Personal data defaults to `unknown`; a model not listed under
`models` counts as `third_country`.

Governance values belong to this file only. `overrides.yaml` with a
`governance` key, or a declaration/override that sets `classification`,
`personal_data`, `data_subjects`, `handling` or `governance` directly, refuses
the render. An add-on (or an operator declaration) may *suggest* values,
which the operator confirms:

```yaml
knowledge:
  sources:
    - id: wiki.main
      governance_proposal: {classification: internal, personal_data: ordinary, data_subjects: [employees]}
```

### What reaches the map

Each manifest carries only `handling: {classification, personal_data}` with
the values the operator confirmed (`unclassified` / `unknown` otherwise) — an
informational label for answers, not an instruction and not a protection.
Owners, references, proposals and the policy never reach a manifest or the
index. For its checks the inventory also notes an agent's model and, per
server, whether it is selectable in free chat and whether a header named
`Authorization` or containing `api-key`/`token`, or an admin `apiKey`, holds a
credential that is the same for every user (no `{{LIBRECHAT_...}}` placeholder
and no `customUserVars` variable). These facts stay in the renderer and
`lints.yaml`, per server in its `servers` block; the credential value itself
is never written there.

### Policy findings

Each render adds governance findings to `lints.yaml`, next to the quality
findings, each with an action level and a concrete `fix`:

| code | level | when |
|---|---|---|
| `classification_open` | medium | one bundled finding: N entries not yet classified (listed in `subjects`) |
| `classification_downgraded` | high | operator classification below the add-on's proposal |
| `personal_data_unknown` | medium; high with a rag path | personal data not documented |
| `personal_data_without_ropa` | high if set by the operator, medium if only proposed | personal data without `ropa_ref` — only once any entry uses `ropa_ref` |
| `open_confidential` | high | a confidential (or effectively confidential) entry is visible without roles or to a broad role |
| `special_data_broad_access` | high | special/criminal data visible without roles or to a broad role |
| `rag_copy_sensitive` | high (strictly confidential, special, criminal), medium (confidential) | a vector-index copy bypasses the source's rights and deletions |
| `embedding_model_policy` | high | the embedding model's tier is not allowed for a rag source's data |
| `agent_model_policy` | high | an agent's model tier is not allowed for an entry it reaches over its servers |
| `unclassified_model_in_use` | high | an agent or embedding model without a tier (subject: the model name; one finding per model) |
| `confidential_in_free_chat` | medium | a server reaching confidential or special data is selectable in free chat |
| `mcp_static_credentials` | high | a server with a shared credential reaches internal or personal data — the target system no longer sees the user |
| `a2a_external` | medium | an Agent2Agent target outside the installation's network (not a private address, bare service name or internal suffix) and no record for that entry |
| `governance_unknown_key` / `governance_unknown_entry` | low | an ignored key, or a record for an id not on the map |
| `exception_expired` | medium | an exception passed its `expires` date |

Undeclared servers are part of this: they count in `classification_open`
and get `personal_data_unknown` (medium) until the operator records them,
and for the checks they stand for themselves, fail-closed. A declared
server's reach is the declared entries whose access paths target it, plus
its own entry once the operator has a record for it.

An exception is active through its `expires` day and keeps its finding in
the list, marked with the `exception` it falls under; from the day after, the
finding returns unmarked together with `exception_expired`. The management
interface adds its own live checks against the model gateway
(`origin: manager`); exceptions may name those too.

### lints.yaml for the management view

The renderer computes, the management view displays; no governance rule is
implemented twice. Besides `generated_at`, `findings` and `warnings`,
`lints.yaml` carries:

| key | content |
|---|---|
| `proposals` | `{<entry id>: <governance_proposal>}` of the declarations |
| `policy` | the effective policy, defaults filled in |
| `exceptable` | the finding codes an exception may name (renderer and manager codes) |
| `agents` | per agent `{model: {provider, name} or null, tier, tier_declared, result, reached}`; `result` is `ok`, `attention` (a reached entry the tier does not allow, or a model without a declared tier) or `not_assessable` (no model, e.g. an Agent2Agent agent — never `ok`); `reached` lists `{entry, classification, personal_data, via, allowed}` with the effective values the checks used (`allowed` is null without a model) |
| `servers` | per tool server of the chat, keyed by the id the manifests name it with (its catalog id, else its name in the chat), also without a finding: `{chat_servers, server_entries, credential, free_chat, entries}`. `credential` is `shared` (one credential for every caller), `person` (the person's token, own key or own OAuth sign-in) or `not_determined` (the render finds neither where it looks: headers named `Authorization` or containing `api-key`/`token`, `apiKey`, OAuth). `free_chat` says whether free chat offers the server; `entries` what it reaches, as for the findings. Two chat servers of one catalog entry share a record with the weaker facts. The map's own server is not listed, and the block is left out while the chat configuration cannot be read |
| `telemetry` | `{retention_days, source}`: how long the map server keeps routing telemetry, and why (`explicit`, `professional_secrecy`, `default`; see [Refinement and telemetry](#refinement-and-telemetry)). `retention_days` is null where the set value is no number |

Each finding has `severity`, `code`, `target`, `message`, `origin: render`
and `category` (`quality` or `governance`). Governance findings add a `fix`
and `params` — the structured values of `message` and `fix`, so the
management view can phrase them in its own language — and, under an active
exception, `exception: {expires, reason?, accepted_by_role?, risk_ref?}`.
`classification_open` has no target and lists its entries in `subjects`.
The quality finding `override_omits_declared` carries `params` too: `entry`,
`left_out` (field to items) and `fingerprint`.

| code | `target` | `params` keys |
|---|---|---|
| `classification_open` | null | `count`, `proposed_count`, `entries` |
| `classification_downgraded` | entry id | `entry`, `classification`, `proposed` |
| `personal_data_unknown` | entry id | `entry`, `rag` |
| `personal_data_without_ropa` | entry id | `entry`, `personal_data`, `proposed` |
| `open_confidential` | entry id | `entry`, `classification`, `classified` |
| `special_data_broad_access` | entry id | `entry`, `personal_data` |
| `rag_copy_sensitive` | entry id | `entry`, `classification`, `personal_data` |
| `embedding_model_policy` | entry id | `entry`, `classification`, `personal_data`, `model`, `tier`, `allowed_tiers` |
| `agent_model_policy` | agent id | `agent`, `model`, `tier`, `entries`, `allowed_tiers` |
| `unclassified_model_in_use` | model name | `model`, `agents`, `embedding_for` |
| `confidential_in_free_chat` | server entry id | `entry`, `server`, `entries` |
| `mcp_static_credentials` | server entry id | `entry`, `server`, `entries` |
| `a2a_external` | entry id | `entry`, `host` |
| `governance_unknown_key` | key path | `key` |
| `governance_unknown_entry` | entry id | `entry` |
| `exception_expired` | the exception's subject | `finding`, `subject`, `expires` |

### Wording

Findings support documentation duties such as the record of processing
activities or an asset inventory; they are no legal assessment. Speak of
"policy findings" and "action needed (high/medium/low)"; never describe an
installation as compliant, a rule as enforced, or a finding as a violation,
and call aggregated telemetry "pseudonymised, aggregated", not anonymised.

## Routing behaviour and calibration

Routing scores one embedding centroid per source (via LiteLLM, so local-first
installations stay local; without an embedding model a lexical fallback keeps
the server functional). Declared non-coverage demotes a source and boosts its
`instead` target; near-ties between sources sharing a topic go to the declared
`source_of_truth_for`; results carry match grades and reasons.

Two honesty mechanisms need deployment-specific calibration in
`ai/knowledge-map/.env`:

- `KM_ABSTENTION_THRESHOLD` — below this relevance the server abstains
  ("not available in the mapped sources") instead of ranking noise.
- `KM_AMBIGUITY_MARGIN` — top-2 results closer than this are reported as
  ambiguous instead of silently resolved.

During an embedding outage the server keeps answering with the word matcher
(responses carry `degraded: true` and their own floor,
`KM_LEXICAL_ABSTENTION_THRESHOLD`, default 0.3) instead of erroring out or
abstaining on everything. Its score is the share of the need's weighted words a
source accounts for, not a cosine, so a floor calibrated for the earlier fallback
(default 0.2 before papaia-knowledge-map 0.4.0) does not carry over.
`KM_RANKING` chooses what ranks: `auto` (default: embeddings where an embedding
endpoint is configured, else the word matcher), `lexical` (the word matcher only;
no embedding call is made, so questions never leave the map) or `embedding`
(embeddings only; the server does not start without an endpoint).

Calibrate both against a gold set of real questions with expected sources:

```yaml
questions:
  - q: "How does the on-call escalation work?"
    kind: single          # exactly one correct source (scored as hit@k)
    expect: [wiki.main]
  - q: "Summarise customer Y: open tickets and unpaid invoices"
    kind: multi           # all listed sources are needed
    expect: [crm.main, erp.main]
  - q: "What is the depreciation period for a heat pump?"
    kind: abstention      # nothing mapped can answer; the map must abstain
    expect: []
```

An item may also name the `roles` of the asking user. Keep the gold set in
`overlay/knowledge-map/goldset.yaml`; the service reads it for evaluation
runs, which the management page starts through the admin API
(`KM_ADMIN_TOKEN`), and to counter-check refinement suggestions. It is the
only operator file the service mounts — declarations, overrides and
governance metadata stay on the host. The render creates an empty gold set
(`questions: []`) when there is none.

## Refinement and telemetry

Routing telemetry (JSONL) accumulates in the `knowledge-map-telemetry` volume.
From it and from `report_outcome` feedback the service derives refinement
**suggestions** (example questions, delimitations, source-of-truth decisions,
declarations for undeclared servers, gold questions). Nothing is applied
automatically: an administrator accepts a suggestion on the management page,
which writes it as an override. Suggestions need support from several
distinct role profiles, are masked and screened, capped per source and
checked against the gold set. It carries no caller identifiers (the role
set is stored only as a hash). What happens to the distilled need texts,
which routinely derive from user questions, follows `KM_LEARNING_MODE`:

- `off` (default) — no need texts are kept: records hold only the shortlist
  with scores, the abstention code, the outcome, a role hash and the time;
- `aggregate` — need texts are masked when they are written (mail addresses,
  phone numbers, IBAN-like strings, long digit runs; **not names**) and shown
  only aggregated (pseudonymised, aggregated — not anonymised); the time is
  kept at day precision;
- `full` — need texts are kept verbatim, with the full time.

With `off` the counts, the abstention rates and the feedback of `report_outcome`
(which source answered, was empty or was wrong) keep working, and so do the
suggestions that need no text: source-of-truth decisions and declarations for
undeclared servers. What needs the question texts stops: the suggestions of
example questions, delimitations and gold questions, and the list of unanswered
questions on the management page. The records are not time-coarsened either:
`off` keeps the full time stamp, where `aggregate` keeps the day. Where a set of
roles belongs to one person only, role hash and time can point to that person,
and otherwise the time can be matched with the time of a chat message;
`KM_TELEMETRY_RETENTION_DAYS=0` records nothing at all. To turn the texts on,
set `KM_LEARNING_MODE=aggregate` in `ai/knowledge-map/.env` and run
`papaia-ctl start`; from then on names in
questions can be stored, because masking does not catch them.

Installations that did not set `KM_LEARNING_MODE` change from `aggregate` to
`off` with the update. The mode acts when a record is written: texts recorded
before stay in the volume until the retention ends, and until then they still
show in the list of unanswered questions and in the suggestions. The command
that deletes them at once is given below (it also removes the recorded outcomes
and counts). It reaches the volume only: backups taken before still hold the
texts, and texts accepted from a suggestion stay in `overlay/knowledge-map/`.

Treat the volume as personal data in every mode, `off` included:
`KM_TELEMETRY_RETENTION_DAYS` (default 30) deletes older records, and the
volume belongs in the record of processing activities.

**Professional secrecy.** An installation that works under professional
secrecy (in Germany § 203 StGB: tax advisers, lawyers, doctors) states it once
with `PAPAIA_PROFESSIONAL_SECRECY=true` in the root `.env`. From the next
`papaia-ctl start` the retention then defaults to 0: no routing telemetry, and
with it no suggestions and no list of unmatched questions; decisions on
suggestions and the history of evaluation runs are not kept either. A
`KM_TELEMETRY_RETENTION_DAYS` set in `ai/knowledge-map/.env` (or the root
`.env`) always wins; keep `KM_LEARNING_MODE` at its default `off` under professional
secrecy, also where telemetry is switched on there. `lints.yaml` names the value in effect
and why (`telemetry`).

A retention of 0 deletes nothing: records written before stay in the volume
`knowledge-map-telemetry` and are no longer pruned. The same holds for the question
texts an earlier `aggregate` run recorded. To remove all of them at once, run
`docker compose -p <COMPOSE_PROJECT_NAME> exec knowledge-map-mcp sh -c 'rm -f /telemetry/routing-*.jsonl'`,
or switch the module off and delete its data ([Switching off](#switching-off)).

Where employee representation applies (in Germany the works council), the
telemetry is a technical facility that can observe how people work; settle
these points before enabling it:

- **Purpose limitation** — the data improves routing and nothing else; no
  evaluation of individual users or teams.
- **Access** — name who may open the management page's usage view (the
  `papaia-admin` holders), and keep that list short.
- **Minimum group size** — suggestions and unmatched needs appear only once
  several distinct role profiles share them (the server's minimum, default
  3), so no single person's questions surface.
- **Retention** — at most 30 days.
- **`full`** — only with the works council's consent, e.g. a works agreement.

### Records of processing

The catalogue entry of the map declares no `storage`: the schema asks for a per-person export
wherever personal data is declared, and the telemetry cannot give one. So the generated records
of processing do not list it; the operator enters this processing by hand.

- **What is kept** depends on `KM_LEARNING_MODE` (default `off`) and
  `KM_TELEMETRY_RETENTION_DAYS`: per routing decision and per reported outcome the shortlist
  with scores, the abstention code, the outcome, a keyed hash of the caller's roles and the
  time; with `aggregate` or `full` also the distilled need and the domain, and with `aggregate`
  the time at day precision only. The masking of `aggregate` covers mail addresses, phone
  numbers, IBAN-like strings and long digit runs, **not names**. Where a set of roles belongs
  to one person only, role hash and time can point to that person.
- **How long.** Records are deleted after `KM_TELEMETRY_RETENTION_DAYS` days (30 by default,
  0 under `PAPAIA_PROFESSIONAL_SECRECY=true`; set explicitly, the value wins). `0` records
  nothing; records written before stay until they are deleted as described above.
- **Erasure and export.** The records are kept per role profile, not per person, so the store
  cannot be searched for what belongs to one person: there is no export and no erasure per
  person, only erasure by retention or by deleting the volume `knowledge-map-telemetry`.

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
| `report_outcome(need, source_id, outcome)` | Feedback after using a source; feeds the refinement suggestions. |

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

The server (papaia-knowledge-map 0.3.1) needs the identity provider at an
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
negative knowledge or examples, undelimited shared topics — plus the
governance findings described below, all shown on the management page.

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
server for persons. They are on the map's branch `releases/0.4.0` and come with its
release 0.4.0, which is not published yet: until the core pins it, the server does not
offer them and nothing in the core calls them. The routing telemetry the map keeps
(pseudonymised, `KM_TELEMETRY_RETENTION_DAYS`, 30 days by default) is declared as the
entry's `storage` and appears in the records of processing.

The workplace reaches the map with the person's token, exchanged for the audience, only
after an administrator released it. Three steps, each by a different role:

1. The operator confirms the pairing of the workplace with the map and starts, so the
   realm follows:

       papaia-ctl pairing approve --client=papaia-work --audience=mcp-knowledge-map --effects=rx
       papaia-ctl start

   The effects are read and check; neither needs a second person. What the server
   enforces today: papaia-knowledge-map 0.3.1 checks every call with the effect `read`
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
   with what the person's realm roles allow, exactly as it does in the chat: the roles
   come from the person's own token, which the exchange keeps.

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

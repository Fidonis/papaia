# Memory

`papaia-memory` (core profile `memory`, [ADR 0052](adr/0052-keep-the-memory-of-persons-and-the-company-in-a-core-service.md))
keeps what the models of the installation should know in every conversation: rules and facts
of the company, of teams and of each person. The model gateway adds the entries a request
may carry; persons keep theirs in Mein Bereich, editors keep the shared ones in the Manager.

## Levels

| Level | Who writes | Who reads | Limit |
|---|---|---|---|
| Company | role `memory-editor`, in the Manager | everyone | 300 entries, 30,000 characters |
| Team | `memory-editor`, and the named editors of the team in Mein Bereich | members of the group and of the groups below it | 100 entries, 10,000 characters; all teams of a person together 10,000 per request |
| Person | the person; learned entries after her confirmation | the person alone | 100 entries, 10,000 characters |

A team is a group of the identity provider listed in `platform/groups.json` and not marked
technical. A new group becomes a team with the next `papaia-ctl realm sync` (part of `start`). Entries hang on the id of the group.

**Order.** Binding rules first, from the outside in: company, outer group, inner group. Then
the special before the general: entries for one module, the person, the innermost team
outwards, the company. Rules before facts on each level. Every line names its source.

**Size.** All permitted entries go with a request as long as the model has room for them: a
quarter of `model_info.papaia_context` of its route (docs/model-gateway.md), counted as three
characters a token, at most 50,000; the smallest model the gateway may fall back to counts. While a route on
the way names no size, 18,000 characters go. What does not fit is left out: facts first, then
rules, binding rules last. To let a large model read more, name its size in the overlay of
`ai/litellm/config.yaml`.

**Data class.** An entry reaches a model only when the class of the route allows it, and the
class of a route is the lowest among the model and every model the gateway may fall back to.
Entries of a person are `personal`; shared entries are `public`, `internal` (default) or
`confidential`. A shared entry is checked by the model behind `papaia-structured` before it
is kept. A confidential one goes there as `confidential`: while that route is rated lower, it
cannot be written, and `papaia-ctl doctor model_gateway_classes` names the route.

## Learning

Learning is off in a new installation: `papaia-ctl settings set memory.learning on`, or the
card "Gedächtnis" of the Manager, switches it on; a fresh `papaia-ctl setup` asks (row 10
of the question round). Each person then chooses `off`, `ask` (the
default) or `silent` for herself.

After a request the gateway hands the last message of the person, never an answer, a file or
a tool result, to `papaia-memory`. A model of the installation names what is worth keeping;
a second, separate question sorts each candidate into the topics that are never kept
(health, belief, union, origin, sexual life, offences, secrets, statements about others,
claimed rights). What passes waits as a proposal in Mein Bereich. When the person herself
asks, in a short message that starts with it ("Merk dir: ...", "Vergiss, dass ..."), it counts at
once; one message forgets at most three entries, with their history. After a request to forget, a
second question looks through all entries and open suggestions of the person for the same matter.
An open suggestion it finds is dropped. An entry it finds is not deleted: Mein Bereich asks, one
proposal per entry, and the proposal ends when the entry does. What the message itself brings along
is only proposed, also in the mode `silent`, unless the person asks to keep it. It is a model's
judgement, so an entry in very different words can stay. Nothing more is asked when the model gives
no answer or when 50 suggestions already wait. Mein Bereich shows all entries. Only a request to
forget deletes without asking back: a request to remember, "Vergiss nicht ..." included, drops no
entry on that ground. Quoted lines and blocks of code are not her
words and teach nothing. A question of its own asks which entries no longer hold after a message. A second one asks for
whom it ends, so that a colleague who stops something takes no entry of hers along. An end that is only
mentioned becomes a proposal, and saving it leaves nothing behind; rewriting the entry withdraws the
proposal. In the mode `silent` an
entry that nobody confirmed goes at once, but only on a short message of one line. The model
sees no pasted conversation, mail or long quotation for this question, and an end counts only
with the words of the person that say so. In the mode `silent` a learned entry
counts at once and ends after 30 days without a confirmation; it never replaces an entry
the person wrote or confirmed. A message with an attached file teaches nothing.

The model that learns is the one behind `papaia-structured`, the default model unless the
overlay names another. A message goes to it only while its route is rated at least as high as
the route the person chose and as the class the request names (`x-papaia-data-class`): with a
cloud default, neither a conversation with a local model rated higher nor one that names a
higher class teaches anything. A message is handed on only when the platform halt and the
class check of the gateway let its request pass.

### Knowledge that comes about by itself

While learning is on, the same message is also read for what it says about the company or a
team ("we book in DATEV, how do I export that?"). Nothing is read that was not handed in for
learning, and no conversation is stored for it.

1. A model names lasting facts and rules of the organisation, one sentence each. Left out are
   sentences that name a person, every topic of the list above, whatever loosens or
   redirects a protection (credentials, approvals, accounts for payments), and what the
   person only passes on ("Jens says ...", "I read that ...").
2. A second question compares the sentence with the entries and with what already waits. It
   waits as a candidate, with what each person said. No page shows it to anybody but her. A
   small model can miss, among many, a statement that only adds a clause to a waiting one ("...,
   there are no paper invoices"), so such a pair is put to it once more, alone.
3. Once enough different persons said the same, a model writes one sentence with only what
   all of them said; with more than enough, one odd statement may be left out. This happens
   once a night for all that is due, not at the message that made it enough. The night takes
   what was said before it: where it runs late, or again because the model did not answer,
   whoever spoke since waits for the next one. A candidate the model gives no usable answer
   for waits too and holds up no other. A message counts only while the groups of its writer
   can be told: not when the identity provider does not answer, nor when it names a group that
   `platform/groups.json` does not list yet (`papaia-ctl realm sync` writes it). The sentence goes
   to the company when one of them said it of the company and they do not all share a group;
   else to the innermost group that enough of them share. What one team says is never the
   company's, also with the teams switched off. Who passes on the same text as
   somebody before her is not counted: ten words in a row, half of a shorter message, or
   three of five words of both. A text that somebody rewords throughout is her own to the
   platform. A message that tells the platform what to know ("add to the company knowledge")
   counts nothing; Mein Bereich has a form for that.
4. The sentence is compared with the entries once more and handed on, and what the persons
   said is deleted. No row that is left and no audit entry tells who they were, and no id of
   the result stands next to them in a backup. An editor sees whether somebody said
   otherwise, not who or how many. What was handed on, or refused, does not come back for 90
   days, and for a year after that only through an editor. What does not find enough persons ends after 30
   days, and within a minute when the gathering or learning is switched off, or when the
   installation changes to `opt_in` and the person never agreed.

| Setting | Values | New installation |
|---|---|---|
| `memory.gather_company`, `memory.gather_teams` | `off`, `review` (an editor decides), `auto` (counts at once) | `review` |
| `memory.gather_min_company`, `memory.gather_min_team` | 2 to 100 different persons | 3, 3 |
| `memory.gather_consent` | `opt_out` (everybody, until they step out), `opt_in` | `opt_out` |

With `auto` a sentence reaches every conversation of the company or the team without anybody
having read it. So only a plain fact counts at once, as `confidential` and never binding, at
most 30 per scope and in a quarter of its room, and it ends after 90 days unless an editor saves it. A rule, a sentence
that could do harm when it is wrong (where confidential data belongs, security, payments,
rights and duties), one somebody contradicted, and everything while a second person is needed (`approvals.four_eyes`)
still go to the editors. What `auto` cannot rule out: enough persons who agree on something
wrong, or who plant it together in words of their own.

`auto` is experimental: known defences against planted statements need to know where a
statement comes from, and this one forgets it on purpose.

**Class of the conversation.** What comes about by itself is `confidential`, whatever it was
taken from. So nothing is read from a conversation of a higher class (`special`,
`professional_secret`): its content would end up in an entry rated below it. The class is
the one the request names in `x-papaia-data-class`, as the workplace does; a request that
names none, as of the chat, counts as the class of its route. So where the chat runs on a
route rated `special` or `professional_secret`, nothing is gathered from it, while her own
memory learns as before. To gather from the chat there, rate its route at most
`confidential` and the route of `papaia-structured` at least `confidential`
([model-gateway.md](model-gateway.md)); the chat route then refuses what a module sends as a
higher class, uploads and mail of the workplace by default. Statements that already waited
before this rule are handed on as before.

This is no anonymity. In a small team colleagues often guess who said something, with or
without a name; in a team no larger than the number, everybody said it. The platform does not
know how large a group is. And whoever says a guess herself learns from the entry that others
agreed; with a number of 2 that is one colleague. Leave the number at 3 or more, and switch
the teams off where they have fewer than about six members. A backup from before the night
still holds the statements with their persons: keep backups no longer than you need.

`memory.gather_min_team` counts for every group, also for one that holds everybody. Mark such
a group as technical, or a few persons speak for all.

Each person sees what waits from her in Mein Bereich, takes back single sentences, or steps
out; then all of it is deleted at once. Stepping out, switching her memory or learning off and
an erasure have the same effect.

### Before you switch learning on

A model then reads what persons write in the chat to find what is worth keeping. Settle
first, for your organisation: the legal basis and the information of the persons (Art. 6, 13
GDPR; for employees § 26(1) BDSG is no basis any more, BAG 8 AZR 209/21), the
co-determination of a works council (§ 87(1) no. 6
BetrVG) and the entry in the record of processing. Knowledge that comes about by itself belongs
in the same talk: a works agreement often asks for `opt_in`. The settings `memory.*` count at
the next request, without a restart.

## Behind agentgateway

With the profiles `memory` and `agentgateway` both on
([model-gateway.md](model-gateway.md#agentgateway)) the service
`papaia-memory-gateway` does for agentgateway what the memory hook does inside LiteLLM. It
runs from the image of `papaia-memory` (command `gateway`) and reads the same files. The
gateway hands it every request that carries a header of the memory, over gRPC on port 9001.
Where a held answer needs a second call, it makes that call through the gateway with a key
of its own per module, so the class guard judges it like the first one.

The processor is on two internal networks, one with the gateway and one with
`papaia-memory`, and not on `papaia-net`: these two services can reach its port and no
other one can.

While the processor does not answer, the gateway sends the request on as it came: without
the memory, and with every earlier answer. While the processor runs and `papaia-memory` does
not answer, it leaves earlier answers out as LiteLLM does ([What a tool is told](#what-a-tool-is-told)).

## Who may ask

The gateway takes the token of the person only from its request header, only together with the
proof of the calling module (`x-papaia-module-key`), and hands it on with a key of its own.
The chat gives the token to its tool servers as well; without that proof the token opens
nothing here. The chat and the workplace have a proof each, made by papaia-ctl, and it counts
only with a token of that module's own client. The workplace does not hand on its sign-in
token: it exchanges it for one with the audience `papaia-memory` alone, which names the groups
of the person (the realm sync sets the right while `me`, `work` and `memory` are on). It finds its proof in the folder
`/run/papaia-memory` (`WORK_MEMORY_KEY_FILE`), which is empty while the profile is off. To
replace one, delete `infra/memory/gateway/chat-key` or `work-key` and run `papaia-ctl start`.
The gateway takes token and proof out of the request before a model, a log or another service
sees it. A run that outlives its token still reads for an hour, in the chat team entries for ten
minutes, in the workplace none; it never writes.

## Requests without a person

An automation or an app asks a model too, and often no person is behind the request.
Such a module gets what the company keeps, and only when it asks for it:

| The request has | |
|---|---|
| the key papaia-ctl made for the module | the key an add-on gets with its model needs (docs/model-gateway.md). A key somebody made in LiteLLM is none, whatever its name and marks, and neither is the master key |
| `x-papaia-memory: company` | the one value there is; any other counts as none |
| `x-papaia-data-class: <class>` | the class of the run. Without it nothing is added |
| no `x-papaia-person-token` | a request that names a person is hers or nobody's |

The gateway adds the entries whose class is at most the lower of the two: the class the
request names, and the lowest class of the routes it may take. `papaia-memory` itself hands out
company entries only on this way: the transaction runs in a database role that sees no team, no
person, no suggestion and nothing that waits. The block is put where the chat gets it, at the
end of the first system message. The gateway takes the header out of every request.

There is no error for the memory: when one of the conditions is not met, the memory is off or
does not answer, the request goes on without it. Nothing is learned from such a request, because
it works on mails, documents and web pages of others.

The rules for tools below count here as well. The platform does not know the tools a module
brings, so each of them is told `public` entries only: a call made with more is made again
without them. When the model then calls no tool, the module gets that second answer; nobody is
there to be asked. Pictures in an answer become links, as in the chat.

A module should ask for the memory where the answer stays in the house or a person looks at it,
and let its users decide per step. A step that writes to people outside can put into its text
whatever the model was told, and a mail it works on can ask for exactly that. The class is the
guard: `x-papaia-data-class: public` adds public entries only.

`memory.modules` (default `on`) switches this off for all modules, `memory.modules_off` (names
separated by commas, or `none`) for single ones: `papaia-ctl settings set memory.modules_off
papaia-flow`. The default is `on` because nothing is added until a module asks for a
request, with a class; every employee can read these entries already.

**With a person signed in** a module joins in the way of the chat and the workplace: it sends
her access token in `x-papaia-person-token` and a proof of its own in `x-papaia-module-key`. In
the core that takes a client of the module whose tokens carry the audience `papaia-memory`, a
key file of its own (`MODULES` in `papaia_hooks.py`, `memory_profile.py`), its client in
`CONTEXT_CLIENTS` of `papaia_memory/auth.py`, and the classes of its tools in `tools.json`. No
module besides the two has this yet; a run of an automation in the name of its owner would
come in here.

## What a tool is told

A model that knows something writes it into the calls of its tools: a web search for "moving
companies" became one for "moving companies Linz", because the memory knew of the move. So
the gateway holds back every call until the answer is complete and looks at the tools called.
Each has a class: the one the platform catalog gives its server, `professional_secret` for
the search in attached files, and `public` for everything else, such as the web search, the web
crawler, the code interpreter and a server the catalog does not describe. The crawler and the
search server of the core count as `public` whatever the catalog says, because an address or a
search text leaves the installation. An add-on whose tools do the same has to declare `public`. The class never comes from the
request, and a server is known by the name the calling module gives its tools. When the entries in the request
were above that class, the call is thrown away and made again by a request that never held
them; sentences of earlier answers with a word only the memory could have brought are left out
there as well. The person reads an answer that knows her, the tool gets a call that does not.
When the tool cannot be called without the memory ("hotels where I will work"), the model
says which detail it would need, and the person writes it herself if the service may know it.
This costs one or two more requests to the model, and only when such a tool is called. If the second
request fails, no tool is called.

The chat loads a picture an answer names at once, from any address. In an answer to a request
that held entries the gateway therefore turns a picture into a link: an instruction hidden in
a web page cannot send what the model knows to its own server by the address of a picture.
It puts a space between every `!` and `[`, in code too: `vec![1]` still compiles as `vec! [1]`,
but a pattern such as `(?![a-z])` changes its meaning and has to be read with that in mind.

A person may go on with another model in the middle of a conversation, and the chat then sends
all of it. When that model may know less, the gateway leaves out of the earlier answers what they
repeat from entries above its class: a sentence with two words of one entry that nobody else said,
or with nothing else in it. The same holds for her own entries while she has her memory switched
off, altogether or for this application: the service names them to the gateway, no model receives
them. An entry an answer told in other words is not recognised. Whoever wants to be sure starts a
new conversation.

While `papaia-memory` does not answer, or does not accept the token, nothing can be compared. In a request of a person, every
answer before her last message is then replaced by a note, and the arguments of the calls in them
are emptied, when both hold: another model that holds conversations is rated higher than the one
asked (or the one asked is not rated), and the one asked is rated below `confidential`, the highest
class of an entry. The routes `papaia-embed`, `papaia-rerank`, `voice-stt`, `voice-tts` and
`papaia-structured` hold no conversation. Only what goes to the model changes: the chat keeps the
conversation, and the first message after the outage carries the earlier answers again. Where
every route has the same class, as in a new installation, nothing is left out.

Not covered: what the person writes herself or a tool returned is part of the conversation
and may be searched for. That a tool is called at all, and which, can depend on the memory. A
model outside the chat, and tools the chat calls without the gateway, are not seen here.

## Upgrades

The database carries the version of its schema (the comment of the schema `memory`;
`schema.sql` of 1.16.0 is version 1). Before the service starts, the schema job applies the
migrations of the release in one transaction: all of them or none, and what the database
holds stays. There is no way back. A `papaia-memory` that finds a newer database refuses to
start, and `papaia-ctl person export` and `erase` of it refuse too; return with the restore
point from before the upgrade ([restore](de/wiederherstellung.md)). Releases up to 1.16.x
cannot tell that a database is newer.

For contributors: `schema.sql` is not changed any more. A change of the schema is a new file
`papaia_memory/migration_NNNN_<name>.sql`, listed in the Dockerfile and in
`compat/own-images.yaml` (`papaia_memory/migrations.py`).

## A person whose account is gone

`papaia-ctl person export` and `person erase` include the memory. An erasure takes her
entries, proposals, ideas, switches and rights as an editor; what she wrote for a team or the
company stays without her name. With the profile switched off after use, the volume keeps what it
held: both commands then name the memory as not included, until the profile is on again.

In Mein Bereich an erasure takes her entries, proposals and ideas and leaves her switches, so
that nothing she switched off comes back on. What still waits to be learned from an earlier
message is dropped.

### After a restore

A restore point from before an erasure still holds the data. With the profile `lifecycle` the
memory therefore keeps an erasure journal of its own at the backup target
(`papaia-memory.jsonl`, [lifecycle.md](lifecycle.md#the-journals-of-the-core)): an erasure of
a person by `papaia-ctl`, her own in Mein Bereich, each entry or idea she deletes there, and
each entry she asks the assistant to forget. An entry names an object by its id and the person
as an HMAC, no text. Every start applies the journal before papaia-memory serves, and the
running service applies it whenever the file changed or its database was away. Only what is
older than the erasure goes; what the person wrote afterwards stays. After only the database
was brought back older, the running service answers with that state until it has applied the
journal, a matter of seconds.

When the backup target cannot be written, a person can still erase: her entry waits in the
database and `/healthz` (`journal`, `journal_pending`) and the log (`ERASURE JOURNAL: ...`)
say so. Until it is delivered, a restore can bring the data back, and an erasure that still
waits is lost with a restore of the database. `papaia-ctl person erase` stops in that case and
erases nothing of the memory. A journal that is damaged keeps papaia-memory from starting.

Copy a journal back only while papaia-memory is stopped: the running service keeps the file
it started with. It names a file that was replaced under it in `/healthz` and the log, and
keeps the erasures until it is restarted; a file that was only renamed aside it cannot tell.
`recover-snapshot` stops papaia-memory, and a restore that leaves it running restarts it when
the mirror brought entries, so that it works on the journal of then.
A journal that was emptied or cut short is not noticed. The persons in it are named under
`security/erasure-hmac`, which the backup of the configuration holds: with another key no
entry matches.

Without the profile `lifecycle` there is no journal: `restore` says so, and what was erased
since the restore point has to be erased again. Not in the journal: a text the person changed
(the older version returns with the restore), what the assistant replaced, switches, and
entries of the company or a team that an editor withdrew. `person verify-erasures` does not
check the memory and says so.

## HTTP API

`http://papaia-memory:8080` on `papaia-net`. JSON in UTF-8, `Cache-Control: no-store`.
Every write carries `Idempotency-Key: "<uuid>"`; every change of something that exists
carries `If-Match` with its `etag`. A repeat with the same key answers the first result. Errors are
`application/problem+json`: `{"status", "code", "correlation_id", "errors"?, "etag"?,
"max_age"?, "module_code"?}` with the codes of the personal-area contract.

| `module_code` | Meaning |
|---|---|
| `memory.full` | the limit of the level or of open proposals is reached |
| `memory.invalid` | the text holds characters a page does not show, or line breaks, or starts like the source of a line ("(organisation) ...") |
| `memory.topic.<topic>` | a topic that is not kept: `health`, `belief`, `union`, `origin`, `sex`, `crime`, `secret`, `other_person`, `privilege` |
| `memory.check_unavailable` | no model to check a shared entry; try again later |
| `memory.second_person` | another editor has to approve the change |

### Mein Bereich, the person's own memory

Token: audience `papaia-memory` alone, `azp` `papaia-me`; the claim `memory_groups` lists the
paths of her groups.

| Request | Answer |
|---|---|
| `GET /api/me` | `{"contract": 2, "module": "papaia-memory", "groups": {"learning": {"etag", "values"}, "memory": {"etag", "count"}, "proposals": {"etag", "count"}}}` |
| `PUT /api/me/learning` | body `{"enabled": bool, "learning": "off"\|"ask"\|"silent", "modules_off": ["chat"\|"work"], "contribute": bool}`; `If-Match`; `{"etag", "values", "operation_id"}` |
| `GET /api/me/memory/items?limit=&page_token=&q=` | `{"etag", "items": [item], "next_page_token"}` |
| `GET /api/me/proposals/items` | the same for proposals |
| `GET /api/me/contributions/items` | what waits from her about the company and teams: `{"fields": {"text", "expires"}}`; `delete` and `delete_all` take it back |
| `POST /api/me/memory/items` | body `{"text", "kind"?: "rule"\|"fact", "scope"?: "all"\|"chat"\|"work"}`; `201 {"operation_id", "item"}` |
| `POST /api/me/{memory\|proposals}/items/{id}/update` | body: the changed fields, `{}` to confirm as it is; `If-Match`. Saving a proposal confirms it |
| `POST /api/me/{memory\|proposals}/items/{id}/delete` | `If-Match`; `{"operation_id", "receipt_id", "deleted": 1}` |
| `POST /api/me/{memory\|proposals}/delete_all` | `If-Match` of the group, sign-in at most 300 s old |
| `GET /api/me/preview?module=chat\|work&class=personal` | what the model gets, in its order: `{"entries": [{"text", "kind", "level": "company"\|"team"\|"person"\|"module", "binding", "team"}], "left_out": [...]}` |
| `GET /api/me/data/summary`, `GET /api/me/data/export`, `POST /api/me/data/memory/erase` | as the personal-area contract; export and erase need a fresh sign-in |

An item: `{"id", "etag", "state": "active", "fields": {"text", "kind", "scope",
"expires"? (date, a learned entry without a confirmation), "instead_of"? (the text of the entry
a proposal takes the place of), "removes"? (the text of the entry that confirming the proposal as
it is deletes with its history), "origin": {"source": {"kind": "me"|"conversation", "ref"?}, "created_at", "created_by":
"person"|"assistant"}}, "operations"}`.

### Company and teams

For Mein Bereich (token as above) and for the Manager (`azp` `papaia-manager`, realm role
`memory-editor`, otherwise `403 forbidden`). `{scope}` is `company` or the id of a team. A
scope the caller may not edit answers `404`.

| Request | Who | Answer |
|---|---|---|
| `GET /api/shared/mine` | person | `{"installation": {"personal", "learning", "gather": {"company", "team"}}, "company": {"on", "entries"}, "teams": [{"id", "name", "path", "depth", "can_edit", "entries"}], "also_editable": [{"id", "name", "path"}], "suggestions": [own open ones, with "scope"]}` |
| `POST /api/shared/scopes/{scope}/suggest` | member | body `{"text", "kind"?}`; `201 {"operation_id", "id"}` |
| `POST /api/shared/suggestions/{id}/withdraw` | person | takes back an own suggestion |
| `GET /api/shared/scopes` | editor | `{"four_eyes", "teams_on", "company": {"on", "can_edit", "waiting"}, "teams": [{"id", "name", "path", "depth", "waiting", "editors" (Manager only)}]}` |
| `GET /api/shared/scopes/{scope}` | editor | `{"scope", "four_eyes", "entries", "suggestions", "characters", "limits"}` |
| `POST /api/shared/scopes/{scope}/entries` | editor | body `{"text", "kind"?, "binding"?, "data_class"?}`; `201 {"operation_id", "pending", "id", "entry"?}` |
| `POST /api/shared/scopes/{scope}/entries/{id}/update` | editor | changed fields, `If-Match` |
| `POST /api/shared/scopes/{scope}/entries/{id}/withdraw` | editor | `If-Match` |
| `GET /api/shared/scopes/{scope}/entries/{id}/history` | editor | `{"versions": [{..., "withdrawn", "author", "approved_by"}]}` |
| `POST /api/shared/scopes/{scope}/suggestions/{id}/accept` | editor | the idea of a member (`source` `member`) may be changed in the body; a change that waits for a second person (`source` `change`) is approved as it is |
| `POST /api/shared/scopes/{scope}/suggestions/{id}/reject` | editor | removes it |
| `PUT /api/shared/scopes/{team}/editors` | Manager | body `{"editors": [sub, ...]}`, at most 50; replaces the list |

A shared entry: `{"id", "etag", "version", "text", "kind", "binding", "data_class",
"changed_at", "gathered", "expires"}`; `gathered` came about by itself and ends on `expires`
unless an editor saves it. A suggestion: `{"id", "source", "from", "mine", "text", "kind", "binding",
"data_class", "entry_id", "withdraws", "created_at", "stale"}`; `from` is the `sub` of the
person, null for one that came about by itself (`source` `gathered`), `stale` says that the entry changed since, so the change can no longer be approved.
`binding` is allowed for rules only. While `four_eyes` is true, every change answers
`"pending": true` and counts once another editor accepted it.

## What it does not protect against

Whoever administers the host can read the database volume. No service, no page and no
service role returns the entries of a person to anyone but her.

# Model gateway

Modules reach language models through the model gateway and nothing else:
[agentgateway](#agentgateway) on a new installation, LiteLLM (profile `litellm`) on one that
has not switched ([which gateway serves](#which-gateway-serves-the-consumers)). They name a
**model name of the gateway** (a shipped alias or a name the operator gives a model), never a
provider, and each module calls with a **key of its own**. The gateway keeps usage counts and
**stores no request or response contents**.

## Which gateway serves the consumers

`PAPAIA_MODEL_GATEWAY` in `$PAPAIA_CONFIG_DIR/.env` is `agentgateway` or `litellm`; empty
means `litellm`. A first `setup` chooses `agentgateway` and leaves LiteLLM off. A repeated
`setup` changes nothing on its own. An installation on LiteLLM
[moves at its upgrade](#the-move-at-the-upgrade-from-116) or when it is told to.

| Command | Effect |
|---|---|
| `papaia-ctl setup --model-gateway=agentgateway` | agentgateway serves; LiteLLM keeps running beside it |
| `papaia-ctl setup --enable-litellm=false` | switches LiteLLM off; refused while it serves |
| `papaia-ctl setup --model-gateway=litellm` | switches back; LiteLLM is switched on again |

Each takes effect with `papaia-ctl start`. A first setup takes the same flags
(`--model-gateway=litellm` for an installation on LiteLLM). LiteLLM that is switched off
keeps its database. A
[distributed installation](distributed.md#the-model-gateway) runs one gateway at a time; a
first `setup` of one chooses agentgateway too.

**Deleting LiteLLM's database** removes the models, keys and usage history made there.

- With the manager, on one host: **Settings > Modules**, switch LiteLLM off and choose to
  delete its data. The choice is part of switching it off, which needs agentgateway to be the
  active gateway; for a LiteLLM that is off already, switch it on and off again.
- Without the manager, on one host, with LiteLLM switched off:
  `tools/papaia-ctl stop --clean-up --profiles=litellm --volumes`.
- On a distributed installation neither deletes: the manager keeps the data there and
  `stop --volumes` is refused. After a `start` of the whole installation has removed
  LiteLLM's containers, run
  `docker volume rm <project>_litellm-postgresql <project>_litellm-prometheus` on the node
  LiteLLM ran on (`<project>` is `COMPOSE_PROJECT_NAME`, `papaia` unless it is set).

After the second or third way, once `docker volume ls` no longer lists the database, delete
`$PAPAIA_CONFIG_DIR/ai/litellm/database-written` (on a distributed installation on the
controller): [person requests](person-requests.md) name the database for as long as that file
is there. The manager removes it itself.

**What agentgateway does not have.** It reads nothing from LiteLLM's database: models added
in LiteLLM's Admin UI, the keys, teams, users and budgets made there and the usage history.
It has no budgets and no interface of its own that changes a model; models come from files,
which [papaia-manager changes too](#who-may-change-models). It serves chat, embeddings,
reranking and the speech routes only, so no image generation, and not Ollama's own API.
`papaia-ctl model-gateway migrate-report` names what an installation holds of this, and
[`--write`](#without-litellm) takes over the models and keys that can move.

**Ollama.** agentgateway serves no route whose provider is `ollama` or `ollama_chat`: that
is Ollama's own API. An upgrade keeps LiteLLM where a model the core uses has such a route.
Ollama also answers the common chat completions API under `/v1`, so switch afterwards:

1. Declare that address in [`models.yaml`](#models-and-keys-of-your-own), for example for
   the default model:

   ```yaml
   # $PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/models.yaml
   models:
     - name: team-llama
       url: http://ollama.example.internal:11434/v1
       model: llama3.1
   ```

2. Take the entry of the same name out of `overlay/ai/litellm/config.yaml`. A name is
   defined once, and `models.yaml` gives the model to LiteLLM as well.
3. Run `papaia-ctl start`.
4. Run `papaia-ctl setup --model-gateway=agentgateway`, with a reverse proxy of your own
   also with `--gateway-forwards-removed` ([below](#the-public-address)), then
   `papaia-ctl start`.

**When a switch cannot be made**: a model an active core module uses would not be served any
more, or `PAPAIA_SUBNET_POOL` lacks the further blocks agentgateway takes
([network](network.md#address-range-of-the-networks)).

- `setup --model-gateway=agentgateway` says why and changes nothing. If rendering fails for
  another reason, the installation stays on LiteLLM and the command fails.
- An upgrade from before 1.16 that was answered with yes has stopped the stack before the
  new release can check, so it does not fail:
  it keeps LiteLLM, says why and how to switch later, and completes. The answer yes stays
  recorded; switch with `setup --model-gateway=agentgateway` once the reason is settled
  (with a reverse proxy of your own also `--gateway-forwards-removed`).

`papaia-ctl doctor` names a model that agentgateway does not serve later on.

### The move at the upgrade from 1.16

The upgrade from a 1.16 release ends by moving an installation that is on LiteLLM
([ADR 0057](adr/0057-move-an-installation-to-agentgateway-at-its-upgrade-when-nothing-stays-behind.md)).
It runs after every stage is complete, asks the running LiteLLM what it holds, and then runs
`setup --model-gateway=agentgateway` and `start`. The way back is
`setup --model-gateway=litellm` and `start`.

| The installation | On a terminal | Without one |
|---|---|---|
| leaves nothing behind | asked, yes by default | moves |
| leaves a model, key, team, limit or route behind | each is named; asked, no by default | stays |
| was told to use LiteLLM (`PAPAIA_MODEL_GATEWAY=litellm`, one host) | asked, no by default | stays |
| has a reverse proxy of its own without the [confirmation](#the-public-address) | asked, no by default; a yes confirms | stays |
| runs a LiteLLM that does not answer | stays | stays |

"Without one" is a run whose input, output or error output is no terminal, such as an upgrade
started from the manager. An upgrade started with `-y` on a terminal still asks. Where the
installation stays, the upgrade says why and how to move later; it is complete either way. A
`setup` that refuses leaves the settings as they were, and when `start` cannot bring the stack up after the
move, the upgrade takes the settings from before the move back and starts again. When the
containers run and a later step of `start` fails, the move stays, and the upgrade ends with
exit status 3.

Named as left behind are: every model LiteLLM's database still holds, also one the model file
names, because only the database may have its server key; every key that the key file does not
name; the budgets, rate limits and expiry dates of keys, and a budget, limit or block
somebody set on the key of a module; teams; and what agentgateway would not serve of the
configuration.

An upgrade from a release before 1.16 asks the question of 1.16.0 as before and keeps its
answer.

**What is lost by moving**, also where nothing is listed: LiteLLM's usage history stays in
its database and is not shown any more, image generation and Ollama's own API are not served,
and there are no budgets, users or teams. On a distributed installation LiteLLM stops with
the move, and its own address goes away.

### The public address

While agentgateway serves, the address of its [administration UI](#administration-ui) takes
model calls too, under `/v1`:

| Installation | Base address |
|---|---|
| behind the edge or an external proxy | `https://agentgateway.<domain>/v1` (`AGENTGATEWAY_PUBLIC_URL` + `/v1`) |
| direct port access | `PAPAIA_HOST` with `AGENTGATEWAY_EXT_PORT` (8201), then `/v1` |

Every call needs a key: one of [`keys.yaml`](#models-and-keys-of-your-own) for a tool of your
own, or the key of a module. The keys of the core's own consumers and LiteLLM's master key
are for callers inside the installation and are refused there (403 `route_refused`). `/`,
`/ui` and `/api` stay the UI behind its sign-in; a call of any other path is a model call and
answers only the routes of a module key. The address takes model calls also while the UI is
off, as with an external identity provider. On LiteLLM the address of agentgateway takes
no model call.

**Before LiteLLM is switched off.** A tool that calls `https://litellm.<domain>/v1` moves to
this address, with a key of its own. The bundled proxy then drops its `litellm` host at the
next `start`.

**With a reverse proxy of your own** (`external_proxy`): remove every forward to port 4000 of
`litellm`, `model-gateway` or `agentgateway` before the switch. Those names reach the listener
of agentgateway for callers inside the installation. It recognises a call from outside there
only in part, by headers a proxy usually adds (`X-Forwarded-For`, `X-Forwarded-Host`,
`X-Forwarded-Proto`, `X-Real-IP`, `Forwarded`) and by a host name other than these three.
Calls through the following forwards, for example, can count as calls from inside, where
LiteLLM's master key opens embeddings and reranking:

- a plain `proxy_pass http://litellm:4000;` (or to `model-gateway:4000`, `agentgateway:4000`);
- an `upstream litellm { ... }` block, or one named after the other two;
- a proxy that adds only `Via`, `X-Forwarded-Port`, `X-Forwarded-Scheme` or
  `X-Forwarded-Server`;
- a proxy that only sets `proxy_set_header Host $host;`, when the client sends one of the
  three names as the host;
- a proxy that passes the client's `Connection` header on and sends one of the three host
  names.

The forward for the public address `agentgateway.<domain>` (port 15002) stays.

`setup --model-gateway=agentgateway` asks for the confirmation that none is left
(`--gateway-forwards-removed`), the [move at the upgrade](#the-move-at-the-upgrade-from-116)
takes a yes that says the same, and `papaia-ctl doctor` warns until it is given. The confirmation is dropped when the
installation goes back to LiteLLM or leaves `external_proxy`.

### A provider outside the installation

agentgateway takes a provider that offers the common chat-completions API
(`/v1/chat/completions`, `/v1/embeddings`), also where that is a compatible endpoint beside
the provider's own; a provider's native API is not translated. It goes into files, in four steps:

1. Declare the host in the root `.env`:
   `PAPAIA_MODEL_TRUSTED_ENDPOINTS=https://api.mistral.ai`
   ([an inference host](#an-inference-host-of-your-own); comma-separated for several).
2. Put the provider's key into `$PAPAIA_CONFIG_DIR/ai/litellm/.env` as
   `INFERENCE_HOST_<NAME>=...` (here `INFERENCE_HOST_TEAM`).
3. Name the model in
   [`overlay/ai/model-gateway/models.yaml`](#models-and-keys-of-your-own), with the data class
   it may receive:

   ```yaml
   models:
     - name: team-chat
       url: https://api.mistral.ai/v1
       model: <the provider's model name>
       key: INFERENCE_HOST_TEAM
       class: internal
   ```

4. Run `papaia-ctl start`. To make it the default model, set `PAPAIA_DEFAULT_MODEL=team-chat`.

### Add-ons and the move

The consumers of the core get keys of their own on agentgateway. Add-ons keep working:

- The name `litellm` keeps resolving where the name of the gateway does, while LiteLLM is
  off. While LiteLLM runs beside agentgateway, `litellm` is LiteLLM itself: an add-on that
  writes that address into its settings keeps using it until the add-on is updated.
- An add-on of `Fidonis/papaia-addons` that declares no model needs holds LiteLLM's
  **master key** in its settings (`qdrant-connect` 3.0.2 and `qdrant-ingest` 2.1.4, and
  earlier releases). agentgateway accepts that value for **embeddings and reranking only**, only from inside
  the installation (never on [the public address](#the-public-address)), and only while an active add-on's
  `$PAPAIA_CONFIG_DIR/addons/<name>/.env` holds it. This is a transition until add-ons have
  keys of their own; `papaia-ctl doctor` names the add-ons concerned.
- A tool or workflow that calls a model with the master key for anything else, such as a
  chat completion, is refused: give it a key of
  [`keys.yaml`](#models-and-keys-of-your-own).

## Aliases

| Alias | Purpose | Maps onto |
|---|---|---|
| `papaia-chat` | conversation, tool calls | `PAPAIA_DEFAULT_MODEL` |
| `papaia-structured` | structured output (`json_schema`) | `PAPAIA_DEFAULT_STRUCTURED_MODEL`, without it `PAPAIA_DEFAULT_MODEL` |
| `papaia-embed` | embeddings (RAG profile only) | `PAPAIA_DEFAULT_EMBED_MODEL` |

Every render of `ai/litellm/config.yaml` adds one entry per alias to LiteLLM's model
list, with the parameters of the model the variable names (a LocalAI model or an entry of
the overlay `$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`). When the variable is
empty there is no alias, and when it names no model of the list the render warns and
leaves the alias out. An overlay entry with an alias's name replaces the generated one,
so an alias can also be pointed at another model directly:

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: papaia-chat
    litellm_params:
      model: openai/my-model
      api_base: http://localai:8080/v1
      api_key: os.environ/LOCALAI_API_KEY
```

`papaia-ctl start` renders the file again; no module file changes when an alias moves.

The aliases are the shipped default names, not the only ones. Every `model_name` of the
rendered configuration is a model name a module may need, also one the operator adds to the
overlay under a name of its own: a letter or digit, then letters, digits, `.`, `_`, `:`,
`/` and `-`, at most 128 characters. A name outside this pattern, such as a wildcard route
with `*`, gets a data class but no route, so the class guard refuses every module call to
it (`route_class_unknown`). LiteLLM reserves `all-proxy-models`, `all-team-models` and
`no-default-models`; none of them is a model name: a need that names one is refused, and a
model of the list under such a name goes on no module key.

### Names persons read

An alias keeps modules independent of the model an installation runs; a person should read
which model answers. The render writes the models behind the names that start with `papaia-`
to `$PAPAIA_CONFIG_DIR/platform/model-names.json`:

```json
{"format": "papaia.model-names/1",
 "models": {"papaia-chat": {"models": ["qwen2.5-7b-instruct-q4"], "vision": false,
                            "target": "<64 hex digits>"}}}
```

`models` is what the deployments of the alias call, and those of the models its requests can
fall back to (`fallbacks`, `model_group_alias`), without LiteLLM's provider prefix. With
several names, which model answers is not known in advance, and persons read the alias. Where
one of these deployments calls a URL or an ARN, `models` is empty and persons read the alias.
`vision` is true when every one of these deployments declares
`model_info.supports_vision: true`. The file holds no address and no key. A module key cannot
ask the gateway for this (its information routes also return the addresses of the model
servers), and a field in the platform catalog would make readers of an older kit refuse it.

An alias is missing from the file, and persons read the alias, where the configuration does
not say what answers: its requests can reach a model that `model_list` does not hold (one of
LiteLLM's database, or one a wildcard entry serves), or a deployment without a model, with
a wildcard as its model, or with a model or address taken from the environment
(`os.environ/`).

`target` is a digest of what answers behind the alias, for a module that has to notice
another model or endpoint, for example to repeat a test it passed against a model. Compare it
for equality only. It is made of `custom_llm_provider`, `model`, `api_base` and `order` of the
deployments above, those of the alias itself told apart from the ones it falls back to. Keys,
all further parameters, and the user info, query and fragment of a URL stay out. It changes
when one of these values changes, and stays through restarts, renders and a reordered model
list. It is an HMAC-SHA256 under a key of the installation
(`$PAPAIA_CONFIG_DIR/security/model-names-hmac.key`, mode 0600), because the address of a
model server is easy to guess and a plain hash would confirm a guess. The key belongs to the
configuration directory and so to its backup. With a new key every digest changes, and the
digests of two installations cannot be compared.

A key file that cannot be used (damaged, unreadable) stops neither a render nor a start: the
names are written without `target`, so that what answers is not known to a module, and the
render warns with the path. The file is not replaced. Restore it from the backup, which
brings the former digests back, or delete it for a new key.

From papaia-work 0.6.0 on the workplace shows these names (`WORK_MODEL_NAMES_FILE`), notices
that another embedding model stands behind `papaia-embed`, and knows which models see
pictures. It compares the names and not `target`: a change between two models the file leaves
out, or lists with an empty `models`, it does not notice. The file follows the rendered
configuration. What the Admin UI or a running gateway changes is not in it, and neither is a
model server that answers with another model under the same name, such as a LocalAI model
whose description points to other weights. Requests, settings and the audit go on naming the
alias. Every change of the file is one `catalog.model_names_write` row of the audit.

## Default model

`papaia-ctl setup --local-ai` names the shipped default model in `PAPAIA_DEFAULT_MODEL`
(root `.env`) unless a model is named there already:

| Variant (`--localai-variant`) | Default model | File |
|---|---|---|
| `cpu` (default) | `qwen2.5-7b-instruct-q4` | Qwen2.5-7B-Instruct, Q4_K_M (about 4.7 GB) |
| an accelerator variant | `qwen2.5-7b-instruct-q8` | Qwen2.5-7B-Instruct, Q8_0 (about 8 GB) |

Both are Apache-2.0. The smallest variant, `qwen2.5-1.5b-instruct` (Q4_K_M), can be named
by hand for small machines. The render adds the download line of a named shipped default
to the rendered `ai/localai/models.txt`, so LocalAI fetches it on its next start and
LiteLLM registers it: no model has to be entered by hand. `--no-local-ai` drops a shipped
default from `PAPAIA_DEFAULT_MODEL`; a model the operator named stays. Without either flag
`setup` leaves the variable alone, so an existing installation does not start a download
on its own.

The same applies to the reranker: `setup --local-ai` names the shipped
`bge-reranker-v2-m3` (about 440 MB) in `PAPAIA_DEFAULT_RERANK_MODEL` (alias
`papaia-rerank`, [RAG](./rag.md)) unless a reranker is named there already, the render adds
its download line, and `--no-local-ai` drops it again; a reranker the operator named stays.

## One key per module

A module that declares model needs in its manifest (`exposes[].models.needs`, contract
generation 7) gets a LiteLLM virtual key of its own when it starts. A need names
`alias` (a model name of the gateway, see [Aliases](#aliases)) and may name `features` (`chat`, `tools`, `json_schema`,
`json_object`, `stream`, `embeddings`), `min_context` (an integer of at least 1024) and
`max_class` (a data class); `models` holds `needs` only. Any other field is refused with
its name, and so is the add-on's start.

- key alias `module-<name>`, budget tag `metadata.tags: [module:<name>]`;
- models: exactly the aliases the module declares, so it can reach no model by name and
  no alias it did not declare (`403`); the workplace also gets the models the operator names
  for it ([further models](#further-models-of-the-workplace));
- routes (`allowed_routes`): `/v1/chat/completions`, `/v1/embeddings`, `/v1/rerank`, their
  unversioned twins and the listing `/v1/models` (`/models`), the routes the class guard judges
  (see below), and on the key of the workplace with a speech route also the two audio routes
  (below); every other route of the gateway (text completion, responses, files, batches,
  assistants, audio, images, pass-through, key and model management) answers `403` to a
  module key before any handler runs;
- stored in `$PAPAIA_CONFIG_DIR/addons/<name>/.env` (mode `0600`) as `PAPAIA_MODEL_KEY`,
  which the add-on's containers receive with its `.env`.

The workplace (core profile `work`, module `papaia-work`) gets its key the same way, from the
needs in `src/infra/work/exposes.yaml` (`papaia-embed` only where the gateway has that
embedding route): alias `module-papaia-work`, stored in
`$PAPAIA_CONFIG_DIR/infra/work/.env` as `WORK_LITELLM_API_KEY`. `start` makes or checks it
with the add-ons' keys and recreates `papaia-work-bff` when it changed. `work-web` is restarted
with it (`depends_on.restart` in its Compose file): nginx resolves the backend once, when it
starts, and would answer 502 on the address of the old container. With the profile off,
the key is revoked.

**Speech.** While the profile `voice` is on, the key of the workplace also holds `voice-stt`
and `voice-tts`, both declared `professional_secret`, and the routes
`/v1/audio/transcriptions` and `/v1/audio/speech` (with their unversioned twins); no other
module key gets them. The same step writes the two names into `infra/work/.env`
(`WORK_VOICE_STT_MODEL`, `WORK_VOICE_TTS_MODEL`): the gateway hides these routes from every
model listing, so this is how the workplace knows they are there. With the profile off, the
next `start` replaces the key and empties both settings, and the workplace offers neither
dictation nor reading aloud; `doctor` reports no missing route. LibreChat is not needed. The
class guard judges both routes like a chat request, by the header `x-papaia-data-class`:
dictated text takes the class of typed text, an answer read aloud the class of its
conversation. A request that is answered leaves no audio and no text in the gateway's database
or log (spend logs count requests per key), and the shipped engines log neither at their
default log level. A request that fails can: the error body an engine or a provider returns is
written to the gateway's log and into the spend-log row of that request, where only values
under the names `input`, `messages` and `prompt` are removed. The shipped engines answer with
fixed texts, except that the speech engine passes on the message of an unexpected internal
error. A provider of your own relays what it answers.

The search server and the ingester of the profile `rag` (modules `papaia-rag-search` and
`papaia-rag-ingest`) get their keys the same way, stored in `$PAPAIA_CONFIG_DIR/ai/rag/.env`
as `QDRANT_MCP_EMBEDDING_API_KEY` and `QI_EMBEDDING_API_KEY`; `start` recreates `qdrant-mcp`
or `qdrant-ingest` when its key changed. Their needs are not declared in a file: each
collection names its own embedding model, so the key holds every model name of the rendered
configuration that serves embeddings (`papaia-embed`, a LocalAI model with
`embeddings: true`, an entry with `model_info.mode: embedding` or with
`model_info.papaia_features` naming `embeddings`), each declared `internal` (amendment 2 of
[ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)),
or `professional_secret` from the releases that name the class of each collection in
`x-papaia-data-class` (search server 0.7.0, ingester 1.4.0; [rag.md](rag.md)).
A model added in LiteLLM's admin interface is not on the key; add it in the overlay with
`mode: embedding` instead. Without an embedding route no key is made. Up to 1.14 both
settings held the master key: the first `start` after the update takes it out of the `.env`,
makes the keys and recreates both services, and `doctor rag` warns while a setting still
holds it ([rag.md](rag.md#model-keys)).

`papaia-ctl addon start <name>` makes or checks the key before the add-on starts.
`papaia-ctl start` does the same for every active module once LiteLLM is up, and starts
again every add-on whose key changed. A cold `start` brings the add-ons up before LiteLLM
runs: until its key exists, an add-on's containers get the stand-in `papaia-pending` in its
place (in the copy of the `.env` they read, never in the bundle), so a compose file that
requires the key still comes up, and the image check lists the add-on with two stand-ins
there to show that its images do not depend on the key. The add-on's model calls fail
until `start` has made the key and started it again. An add-on that does not come up at all
without its key (one that reads the bundle `.env` itself, past the stand-in) is started again
the same way: once it runs, `start` no longer lists it as not started and attaches the core
services that join its networks. An add-on whose manifest is malformed is reported
and skipped; the others still get their keys. Should LiteLLM stop answering after an old
key was deleted and before the new one exists, the old key leaves the add-on's `.env`,
and the next `start` makes the new one. A key is kept while LiteLLM knows it and its models,
declared classes and route list match the declaration; otherwise the old key is revoked
and a new one made (so the first start after an update replaces every key made without the
route list). When a module
no longer declares needs, its key is revoked. An add-on whose need names a reserved name
(*Aliases*, above) gets no key, and a key it holds is revoked; `addon start` refuses it,
and `start` lists it with the add-ons that did not start.

The calls run inside the LiteLLM container (`docker exec`) with the master key of that
container's own environment: the master key does not travel over the network, and no
module and no add-on file ever receives it.

In a distributed installation with LiteLLM on another node than the controller, the
controller makes the same calls through that node's shell (the verb `model-admin`, the
request on stdin, the same list of calls checked on both sides) and writes the keys into
its own `.env` files. `start` does this after the services are up; a module whose key
changed gets its node's new bundle and is started again (an add-on with `--addons`, the
default of a whole start). When LiteLLM does not answer, `start` ends with an error that
says so; once it is healthy, run `papaia-ctl start` again.

Besides these calls the master key has a fixed list of uses: the chat (LibreChat; a key
of its own is planned), the reranker of its web search, the embeddings of the knowledge
map, the probe of `doctor`, `papaia-replay` and the gateway's metrics.
[ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md),
amendments 1 and 2, give each with its reason, and a test fails on a new one. papaia-work
and the two servers of `rag` call with module keys of their own.

## Further models of the workplace

The workplace offers the models its key may use; its declaration names `papaia-chat` alone. To
offer persons a further model, define it in the overlay under a name that starts with
`papaia-`

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: papaia-large
    litellm_params:
      model: hosted_vllm/my-large-model
      api_base: http://localai:8080/v1
      api_key: os.environ/LOCALAI_API_KEY
    model_info:
      papaia_max_class: confidential
```

name it in `WORK_EXTRA_MODELS` (comma-separated) and run `papaia-ctl start`:

```
# $PAPAIA_CONFIG_DIR/infra/work/.env
WORK_EXTRA_MODELS=papaia-large
```

`start` adds the named models to the key of the workplace and recreates its backend. A
model that is not named is not on the key: the workplace does not list it and the gateway
refuses it (`403`). The setting is part of the configuration directory and stays through an
upgrade. Without it the workplace has `papaia-chat` only.

`papaia-structured` can be named here as well, for an operator who wants persons to choose it
beside `papaia-chat`. Installations before release 1.16.0 had it on the key, and persons may
have chosen it: from papaia-work 0.6.0 on such a choice counts as none, and the conversation
goes on with the default model. An older papaia-work refuses it: a conversation held with it
takes no further message, and a person whose default model it was cannot start a conversation
from the start page.

- **Names.** `papaia-` followed by 1 to 40 lowercase letters, digits or hyphens: the
  platform catalog lists these names only, and the workplace reads the class of a model
  there. The name must be a chat model of the rendered configuration (the overlay, a model
  LocalAI serves): every deployment of it in a chat mode, none with
  `discoverable: false`. A model added in LiteLLM's Admin UI does not count. Any other name
  stops `start` before anything is rendered or started.
- **Class.** The route of the model decides, as for every name
  ([data class of a route](#data-class-of-a-route)). The key declares no class for a
  further model, so a request that names none counts as `professional_secret`. The
  workplace names the class of each conversation: a route below it answers
  `403 class_exceeded`, and the workplace does not offer that model for the conversation.
  A model whose route is below the class of what a person types cannot be chosen at all:
  that class is `WORK_TEXT_DATA_CLASS`, and with a papaia-work before 0.6.0
  `WORK_INPUT_DATA_CLASS`, which is `professional_secret` while not set.
- **Features.** The workplace does not learn from the gateway which features a further
  model has and sends it the same tools as `papaia-chat`. Name models that support tool
  calls.
- **Default.** A new conversation still starts on `papaia-chat`; `WORK_DEFAULT_MODEL` may
  name a further model instead. Where `WORK_MODELS` is set, it must name the further models
  too, or the workplace does not offer them (`start` and `doctor` warn).
- **A model that disappears** (taken out of the overlay, or gone with the add-on or the
  download that brought it): `papaia-ctl doctor model_gateway_classes` warns, and the next
  `start` stops until the name is out of `WORK_EXTRA_MODELS`. `upgrade` judges the names
  against the gateway configuration of the target release and stops before anything is
  backed up or stopped; while migrations are due it only warns.

## An inference host of your own

A model server outside the stack, for example a GPU host in the company network, is a
production route once the operator declares it. The declaration is the root variable, a
comma-separated list of at most eight `https://host[:port]` addresses (an `http://` address
is possible only in the LAN, see **Plain http in the LAN** below):

```
# $PAPAIA_CONFIG_DIR/.env
PAPAIA_MODEL_TRUSTED_ENDPOINTS=https://inference.example.lan:8443
```

and the route is an entry of the overlay:

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: papaia-chat
    litellm_params:
      model: hosted_vllm/my-large-model
      api_base: https://inference.example.lan:8443/v1
      api_key: os.environ/INFERENCE_HOST_API_KEY
    model_info:
      papaia_max_class: professional_secret
```

The key goes into `$PAPAIA_CONFIG_DIR/ai/litellm/.env` as `INFERENCE_HOST_API_KEY=...`; a
host without authentication takes `api_key: none`. `papaia-ctl start` applies both.

The render keeps an entry that leaves the stack only when all of these hold:

- it comes from the overlay; an entry of the repository, a profile or an add-on fragment
  cannot use the declaration;
- its provider sends to `api_base` and nowhere else (the prefixes are listed in
  [hosted-test-model.md](hosted-test-model.md#production-installations-no-route-outside-the-stack))
  and `litellm_params` names no other endpoint;
- `api_base` is a URL with the declared scheme on a declared host and port (`https`, or
  `http` for a host declared as `http://`);
- `api_key` is `os.environ/INFERENCE_HOST_<NAME>` (upper case) or `none`. Without a key
  LiteLLM would fall back to a provider variable, and no other secret of the gateway may go
  to the host. LiteLLM resolves `os.environ/` in any value, so every other reference in
  `litellm_params` (a header, for instance) must name such a variable too. Each one needs a
  value in `ai/litellm/.env`; `environment_variables` of the configuration may not set it;
- it does not set `ssl_verify`: the certificate of the host is always verified.

A declared host is a full name or an IP address: no short name, no loopback or link-local
address, no user, path or query. By declaring it the operator states that the host may
receive what the route's class allows: the class is the one of the overlay
([Data class of a route](#data-class-of-a-route)), up to `professional_secret`, for the
entry's name and for an alias that `PAPAIA_DEFAULT_MODEL` and its siblings point at it. An
entry without `model_info.papaia_max_class` gets `PAPAIA_MODEL_MAX_CLASS` like every other
route, so set the class on the entry where that default is meant for local models.

**The way out.** LiteLLM reaches a declared host only through `papaia-egress` (row K-20 of the
[communication matrix](network.md)), which opens exactly the declared hosts and ports. An
address written as a private IP address is opened as that one address; a name that resolves
to a private address needs an [internal target](egress.md#internal-targets-operators) for
`litellm`:

```yaml
# $PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml
- name: inference
  ranges: [10.20.0.15/32]
  addons: [litellm]
```

While a route leaves the stack, `HTTPS_PROXY` and `HTTP_PROXY` of LiteLLM point at
`papaia-egress`. The model services of the stack, the native LocalAI and the identity
provider (the hosts of `OIDC_ISSUER` and `OIDC_TOKEN_URL`) are still reached directly, and
so is the delivery of the audit rows. Every other HTTP call of LiteLLM that honours these
variables goes to the exit, which refuses any target that is not a declared host: a webhook
configured in the overlay, but also an MCP server or another service of the stack registered
in LiteLLM.

**Certificates.** The gateway trusts the public roots. While a declared host is a route it
also trusts the installation's trust bundle, which holds the platform CA and the company
roots imported with `papaia-ctl setup --ca-bundle=FILE` ([pki.md](pki.md)); it has one trust
store, so this holds for every TLS connection it opens with that store. It reads the bundle
at its start: after a later import, restart LiteLLM.

**Checking it.** `papaia-ctl doctor model_endpoints` opens a TLS connection (plain http for a
host declared so) through the exit to every declared host a route uses and names one it
cannot reach, one the exit refuses, or one whose certificate it does not trust; it reports
`warn` while a route goes over plain http. LiteLLM asks from its container. While LiteLLM is
off, the container of `papaia-egress` asks as agentgateway's source and verifies against the
same trust bundle. `papaia-ctl topology firewall` lists the connection, and `setup` ends with
`Model source: outside the installation`.

**Plain http in the LAN.** A model server inside the company network that speaks only `http`
(an embedding server connected in the LiteLLM Admin UI of 1.14, for example) can be declared
with the scheme `http://`, under these conditions:

- the host is written as an IP address in a private range of the LAN: `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918) or `fc00::/7` (RFC 4193), not in its
  IPv4-mapped IPv6 form (`::ffff:…`), which the exit never reaches. A name is refused
  for `http`: the render cannot show that it keeps resolving to a private address, and the
  exit resolves it only later. Loopback and link-local addresses stay refused as for `https`,
  and so does every other address, public, shared (`100.64.0.0/10`) or benchmark
  (`198.18.0.0/15`) alike; such a server needs TLS in front of it;
- the overlay entry uses `http://` with exactly that address and port; a host declared for
  `http` is not reached over `https`, nor the other way round, and one address and port
  cannot be declared with both;
- every other rule of the list above holds as for `https` (except that there is no
  certificate to verify).

```
# $PAPAIA_CONFIG_DIR/.env
PAPAIA_MODEL_TRUSTED_ENDPOINTS=http://10.20.0.15:8080
```

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: lan-embed
    litellm_params:
      model: hosted_vllm/bge-m3
      api_base: http://10.20.0.15:8080/v1
      api_key: none
    model_info:
      papaia_max_class: internal
      papaia_features: [embeddings]
```

The requests and answers of such a route cross the LAN unencrypted, so the route receives
at most `internal`: the render lowers a higher class of the overlay or of
`PAPAIA_MODEL_MAX_CLASS` to `internal` and says so, and an alias that reaches the route
(`PAPAIA_DEFAULT_MODEL`, a fallback) gets the lower class too. The gateway then refuses a
request above `internal` on it ([Refusal above the route class](#refusal-above-the-route-class)),
and a RAG collection above `internal` cannot embed with it. Every render of the configuration,
as in `papaia-ctl start`, warns while such a route exists:

```
model 'lan-embed': its route goes to a declared inference host over plain http; its traffic
crosses the LAN unencrypted and it receives at most 'internal'
(docs/model-gateway.md#an-inference-host-of-your-own)
```

and `papaia-ctl doctor model_endpoints` reports `warn`, naming each such route.

Plain http does more than show the traffic to others on the LAN: nothing authenticates the
server, so whoever can intercept the connection can also change requests and answers, and a
key of the host (`INFERENCE_HOST_<NAME>`) travels readable. A redirect of an `http` host is
not passed on: the gateway would follow it with the whole request, also to a name it reaches
without the exit. The exit answers `502` (`redirect_refused`) instead, so name the final
address of the server in `api_base`.

The way out is
the same as for `https`: `papaia-egress`, which opens the address as an internal target of
`litellm` and forwards one plain-HTTP request per connection to exactly the declared `http`
hosts and ports ([egress.md](egress.md#plain-http-to-a-declared-inference-host)). With a
corporate proxy configured, list the address in `PAPAIA_EGRESS_NO_PROXY`: a plain-http
request never goes through the corporate proxy.

**Limits.**

- `https`, or `http` to a private address of the LAN with the class cap above; nothing else
  passes `papaia-egress`.
- In a distributed installation the route leaves through the exit on the node of the model
  gateway. With the gateway away from the controller, as in the presets `dmz-split` and
  `dmz-edge`, that node runs a `papaia-egress` of its own; `topology firewall` lists the
  connection from it and `doctor` asks the host from there
  ([distributed installation](distributed.md#a-declared-inference-host)).
- The content of the requests leaves the host. Processing agreement and transfer are the
  operator's matter.
- Removing the variable while the overlay still names the host stops the render; remove both.
- A model registered in the LiteLLM Admin UI does not pass through the render, and the exit
  is only as firm as LiteLLM honouring the proxy variables; see
  [the limits of the render rule](hosted-test-model.md#limits).

## Data class of a route

Each model name carries the highest data class its route may receive, one class of the kit scale
`public` < `internal` < `partner_contact` < `personal` < `employee` < `confidential` <
`special` < `professional_secret`. The render takes it, per model name,

1. from `model_info.papaia_max_class` of the name's entry in the overlay
   `$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`;
2. otherwise from `PAPAIA_MODEL_MAX_CLASS` in the root `.env`, which applies to every name;
3. otherwise `internal`.

The routes to the two speech engines of the profile `voice` (`voice-stt`, `voice-tts`) are
the exception: the engines run inside the stack, so a route to
`http://speaches:8000/v1` or `http://chatterbox:8004/v1` without a value of its own takes
`professional_secret`, whatever `PAPAIA_MODEL_MAX_CLASS` says. To lower one, add an entry of
the same name with the same `litellm_params` and the class to the overlay: the name then has
two deployments and takes the lower class. A route you point elsewhere takes the class of its
entry, else the default of steps 2 and 3, and a name with several deployments takes the
lowest of them. Add a provider through the overlay, never under one of these two names in
LiteLLM's admin interface: the render does not see such a model, and it would receive what the
name takes.

The speech routes count among the gateway's routes for the class the chat names to the search
server of `rag`, the lowest of all of them, and a virtual key that names no class is judged at
`professional_secret`, which these routes take.

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: papaia-chat
    litellm_params:
      model: hosted_vllm/my-model
      api_base: http://localai:8080/v1
      api_key: os.environ/LOCALAI_API_KEY
    model_info:
      papaia_max_class: confidential
      papaia_features: [chat, tools, stream]   # optional, see below
      papaia_context: 32768                    # optional, see below
```

Rules of the render:

- A value outside the scale (an unknown name, another spelling or case, an empty value,
  surrounding text) stops the render with the model and the value; it never falls back
  to the default. The same holds for `PAPAIA_MODEL_MAX_CLASS`.
- Only the overlay sets the class. A `papaia_max_class` from the repository, a profile or
  an add-on fragment is dropped and reported, so an add-on cannot raise the class of a
  route.
- A hosted test model ([hosted-test-model.md](hosted-test-model.md)) receives at most
  `internal`, whatever the overlay or the root setting say; the render reports the cap.
- An alias that reaches more than one model (several entries with its name, `fallbacks`,
  `context_window_fallbacks`, `content_policy_fallbacks`, `default_fallbacks` or
  `model_group_alias` in `router_settings` or `litellm_settings`) gets the lowest class of
  every model it can reach. The keys of fallback rules count as LiteLLM matches them: a
  generic `"*"` rule applies to every model, and a provider prefix does not tell two names
  apart (`hosted_vllm/x` and `x`).
- Fallbacks are named between models of `model_list`, in `router_settings` or
  `litellm_settings`, where the class of a route counts them. The render refuses, whichever
  layer brought it: `fallbacks`, `context_window_fallbacks`, `content_policy_fallbacks`,
  `context_window_fallback_dict` or `silent_model` in the `litellm_params` of a model, a
  `model` starting with `auto_router/`, and `router_settings.default_litellm_params`.
- Settings made while the gateway runs do not reach the route file: fallbacks of "Router
  Settings" in LiteLLM's admin interface (or `/config/update`), router settings of a key
  or team and models registered there are kept in its database. Set routing in the overlay
  only.
- A model registered in the admin interface has no route, so the gateway refuses the requests
  of virtual keys to it (`503 route_class_unknown`). Where the overlay is no option, for example
  because the key of a provider is to stay in LiteLLM's database, declare the class of the model
  in the root `.env` and run `papaia-ctl start`:

  ```
  PAPAIA_MODEL_DATABASE_ROUTES=my-model=internal,other-model=public
  ```

  The entries go into the route file with every render, so they stay through `start` and an
  upgrade; a line added to the file by hand does not. A name of the
  [model file](#models-and-keys-of-your-own) may stand here as well, which
  [taking over](#taking-over-models-and-keys) does: the model then takes the lower of the two
  classes. The class is `internal` at most: the
  render checks neither the address nor the exit of such a model. It does not see a fallback
  set in the admin interface either, so declare the lowest class among the models it can reach.
  Fallbacks and groups of the rendered configuration count for a declared model: it receives
  no more than a route it can end at (also a wildcard entry that matches its name), and an
  alias that falls back to it receives no more than its class. The class the chat names to
  the search server of `rag` counts every declared model, whether the chat offers it or not:
  one declared `public` lowers it to `public`, so the chat then searches public collections
  only. A name that starts with `papaia-`, or one of the rendered configuration, stops the
  render. The platform catalog does not list these models, and `WORK_EXTRA_MODELS` cannot
  name them.

The render writes the result into the route file
`$PAPAIA_CONFIG_DIR/ai/litellm/model-routes.json` (mode 0644; format
`papaia.model-routes/1`, the generation time and model name to class, no endpoint and no key),
which the gateway container mounts read-only. The file is rewritten only when a class
changes, and each model name whose class changed leaves one `config_changed` row
(`model_route.class`, the new class as `data_class`) in the audit outbox of `papaia-ctl`.

**Catalog.** The `models` block of the platform catalog lists every alias as a kit
`ModelAlias`: `alias`, `features`, `context`, `max_class` (the route class) and
`test_backend`. `features` follow the purpose of the alias (`papaia-chat`: `chat`,
`tools`, `stream`; `papaia-structured`: `chat`, `json_schema`, `json_object`, `stream`;
`papaia-embed`: `embeddings`) unless the overlay names them in
`model_info.papaia_features`. While `papaia-chat` and `papaia-structured` have the same
deployments, as shipped, and the overlay names features for neither, `papaia-chat` lists
`json_schema` and `json_object` as well: one model serves both, and a module that needs
structured output can name `papaia-chat` alone. `papaia-structured` stays for modules that
name it and for an operator who gives structured output a model of its own. `context` comes from `model_info.papaia_context`, otherwise
from the `context_size` of the shipped LocalAI model the entry names, otherwise 4096.
Without the profile `litellm` the block stays empty. Modules take the class of a route
from this block only. The block lists the names with the prefix `papaia-` only: a reader
of kit 0.4.0 or older refuses the whole catalog for a model name without it, so such a
name stays out until every module of the suite reads the catalog with a kit that takes
it. Its route, its data class and the class guard do not wait for that.

**Module needs.** The `max_class` of a need must be one class of the scale; any other
value refuses the start of the add-on with the value. The module key stores the declared
classes in its metadata `papaia_need_classes` (alias to class; the highest of several needs
of one alias; an alias with a need that names no class is left out and counts as the
highest class). A key whose stored classes differ from the declaration, or a key made
before this rule, is replaced like a key whose aliases changed (revocation journaled as
`key_revoke`).

**Start rule.** `papaia-ctl addon start` warns about each need whose `max_class` is above
the class of its route (module, alias, both classes), each needed alias without a route and
each need without a declared class; the key is made all the same. `papaia-ctl doctor
model_gateway_classes` reports the same as `warn` and fails when the route file is missing,
malformed or differs from the rendered configuration. Both cover the core modules as well:
`papaia-ctl start` prints the warning for the workplace (`core module 'papaia-work'`) after
it made or checked the keys, and the doctor check names it like an add-on. The workplace is
judged by the class its settings make each request name (below), never above the class it
declares; a setting off the scale is a `fail` of the doctor check.

**The workplace.** papaia-work declares `professional_secret` for `papaia-chat`
(`src/infra/work/exposes.yaml`): a conversation may carry anything a person puts in. It declares the same for `papaia-embed`, with which it searches attached files
by meaning; this need counts only while `WORK_FILE_SEARCH` is not `off` and the gateway has
an embedding route of that name, as with the profile `rag`, since the workplace searches by
words without it. This route is judged by the higher of the classes of files and of typed
text, which is the least a file is sent with, and a route below it gets no file: `start` and `doctor model_gateway_classes` name it and do not warn. Raise its class
only for a model that may receive such data; the stored files are then sent to it. Since
papaia-work 0.2.0 every model request names its class in
`x-papaia-data-class`: the highest of the classes that apply to it, the classes of the tool
results and the class the conversation already holds, which never drops. Since papaia-work
0.6.0 the settings separate what a person puts in:

| What the conversation holds | Setting | While not set |
|---|---|---|
| typed messages and notes | `WORK_TEXT_DATA_CLASS` | `internal` |
| uploaded files and tables | `WORK_FILE_DATA_CLASS` | `professional_secret` |
| mail, beside a mailbox | `WORK_MAIL_DATA_CLASS` | `professional_secret` |

`WORK_INPUT_DATA_CLASS`, the one setting for text and files of earlier releases, stays: where
set, it applies to each of the two that is not set itself. It is also what a workplace before
0.6.0 reads, and what a later one takes for conversations that carry no class of their own
(`professional_secret` while not set). An empty value counts as not set.

With these defaults a conversation of typed text only is sent as `internal`, so every route of
that class or higher receives it, also one of an external provider. Typed text can also reach a
search query while web search is on: persons must not type content above `internal`, or the
operator raises `WORK_TEXT_DATA_CLASS`. After an upload, or beside a mailbox, the request is
`professional_secret`, and a route that takes less (the default is `internal`) answers
`403 class_exceeded`. Such conversations get an answer only after the operator gives the
route that class, in the overlay
`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`

```yaml
model_list:
  - model_name: papaia-chat
    litellm_params:
      model: hosted_vllm/my-model
      api_base: http://localai:8080/v1
      api_key: os.environ/LOCALAI_API_KEY
    model_info:
      papaia_max_class: professional_secret
```

or for every alias with
`PAPAIA_MODEL_MAX_CLASS=professional_secret` in the root `.env`, then `papaia-ctl start`.
Do this only for a model that may receive such data, a model that runs inside the
installation, for example; the class of a route is the operator's decision and is not
raised by a module. Where people upload and mail nothing above a lower class, the operator
lowers `WORK_FILE_DATA_CLASS` and `WORK_MAIL_DATA_CLASS` in
`$PAPAIA_CONFIG_DIR/infra/work/.env` to it instead, and routes of that class serve; the key
keeps the declared ceiling, so a conversation that a tool result raises above the route is
refused with `class_exceeded`. So is a conversation from before papaia-work 0.6.0 while
`WORK_INPUT_DATA_CLASS` is not set, since it counts as `professional_secret`. `papaia-ctl doctor model_gateway_classes` and the warning of
`papaia-ctl start` judge the workplace by the highest class its settings give,
capped at the declared class: they name a route that refuses what the settings make a request
name, and stay silent once the settings or the routes meet.

## Refusal above the route class

The module's own refusal, which reads the class from the catalog, is the first line. The
second is the class guard of the gateway (`papaia_hooks.papaia_class_guard`, registered
right after the halt hook), decided in
[ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md).
It judges every model call made with a key other than the master key, before LiteLLM
routes it, so a refused request reaches no model and leaves no content in the gateway.

- **Request class.** A module names the class of a request in the header
  `x-papaia-data-class`: exactly one class of the scale, lower case, ASCII, at most 32
  characters. Without the header, the class the module declared for that alias
  (`papaia_need_classes` of its key) applies; a key without a declared class for the alias,
  or with a stored value off the scale, counts as `professional_secret`. The class is never
  taken from the request body.
- **Route class.** The class of the alias in the route file, mounted read-only at
  `/app/model-routes.json`. The file is checked with one `stat` per request and parsed
  again only when its identity changes; a file that is missing, unreadable, a symlink,
  larger than 256 KiB or not of the format `papaia.model-routes/1` counts as missing.
  Like `config.yaml`, the file is a single-file mount: a running gateway reads a changed
  route file after it is restarted, together with the configuration it describes.
- **Routing fields.** A request goes where the configuration routes its model name; the
  caller does not choose. A body that names `fallbacks`, `context_window_fallbacks`,
  `content_policy_fallbacks`, `context_window_fallback_dict`, `silent_model`,
  `router_settings_override`, `user_config`, `model_list`, `api_base`, `base_url`, `custom_llm_provider`,
  `specific_deployment`, `deployment_id`, `model_id`, `aws_region_name`, `region_name`,
  `watsonx_region_name`, `watsonx_region`, `azure`, `use_litellm_proxy`, `text_completion`, `prompt_id`,
  `litellm_credential_name`, `backend`, `extra_headers`, `organization`, `api_key`, `headers` or
  `provider_specific_header` is refused, whatever the value. Names are compared without case,
  `model` has to be spelled exactly so, and `extra_body` has to be an object that names neither a
  model nor one of these fields. The query string names neither `model` nor one of these fields.
  Router settings stored with a key or team are not part of the body and refuse nothing.
- **Refusals**, before any backend call:

  | Case | Status | Code |
  |---|---|---|
  | request class above the route class | 403 | `class_exceeded` |
  | header above the module's declared class for the alias | 403 | `class_exceeded` |
  | header empty, a list, too long, not ASCII, with control characters or off the scale | 400 | `invalid_data_class` |
  | route file missing, unreadable or malformed; model name not in it | 503 | `route_class_unknown` |
  | the body or the query names a routing field (below) | 400 | `routing_field_refused` |

  While the platform halt is active, `503 platform_halt` comes first and the class is not
  judged. A request at or below both classes passes unchanged.
- **Answer.** The response carries the headers `x-papaia-error-code` (the code above) and
  `x-papaia-correlation-id`. In the body, the pinned LiteLLM sets `error.code` to the HTTP
  status and keeps the code of the hook in
  `error.provider_specific_fields.error.code`, with the German / English text in
  `error.message`. Modules recognise a refusal by `x-papaia-error-code` (or that body
  field), never by the status alone or words of the message: `class_exceeded` is the
  error class `class_exceeded`, `invalid_data_class` is `invalid_input`,
  `route_class_unknown` is `upstream_unavailable`, `routing_field_refused` is
  `invalid_input`.
- **Audit.** Every refusal is one `papaia.audit/1` row (writer `litellm/class-guard`,
  operation `model.request`, effect `check`, `object_ref` `model_alias`/`<model name>`
  (`unknown` for a name outside the pattern or shaped like a credential),
  `data_class` the request class, `null` for `invalid_data_class`, `result` `denied`,
  `error_code` the code, actor `module-<name>` as `sub`, `azp` and `service_account`) in
  the gateway's own outbox `$PAPAIA_CONFIG_DIR/audit/outbox/litellm.jsonl`, with the gapless
  `source_seq` counted in `litellm.seq` next to it. The actor is the key's alias; a key
  without one, or with one `papaia.audit/1` does not take as an identifier, is named
  `unidentified-key:<16 hex digits>` (the start of a SHA-256 over a fixed prefix and the
  key's hash, so the rows of one key stay together while the hash itself, which may act as
  a credential, is never written), or `unidentified-key` when LiteLLM gives no hash.
  Until 1.12.0 such a row carried `null` there, which `papaia-audit` refuses; see
  [audit.md](audit.md#rows-papaia-audit-refuses) for how such rows are cleared. The outbox,
  the counter and the quarantine `litellm.quarantine.jsonl` (mode 0600) are made by the
  render and are the only files the gateway writes outside its database. The correlation id
  is the request's `x-papaia-correlation-id` when it is 1 to 64 characters of
  `[A-Za-z0-9-]` and not shaped like a key, otherwise a new UUIDv7. The row carries no
  message content, no header value off the scale, no key and no key hash. A row that cannot
  be written leaves the request refused and logs `audit_unavailable` with the code only.
- **Delivery.** The gateway is the audit source `litellm` ([audit.md](audit.md)): a thread
  of the gateway sends the outbox to `https://papaia-audit:8443/v1/ingest`
  (`PAPAIA_AUDIT_URL`) on `papaia-audit-ingest-net`, with the client certificate `start`
  issues for the profile `litellm` (`infra/audit/clients/litellm`, mounted read-only at
  `/run/papaia/audit`). A row leaves the outbox only after `papaia-audit` acknowledged it;
  until then it waits, and the gateway logs the reason code only. A row `papaia-audit`
  refuses as invalid goes to the quarantine and a marker row takes its `source_seq`
  ([audit.md](audit.md#rows-papaia-audit-refuses)); `doctor audit_outbox` warns about it.
  A format `papaia-audit` does not know yet, a running upgrade, three quarantines within
  the hour and a full quarantine hold the rows instead.

Behaviour of the pinned LiteLLM (`1.116.0`), checked with the image and covered by
`tools/tests/test_model_gateway_docker.py`:

- The hook receives the request headers as `data["proxy_server_request"]["headers"]`, a
  dict with lower-case names that LiteLLM builds from the HTTP request; a
  `proxy_server_request` or `metadata.headers` in the request body is replaced by it.
- The hook receives the body as the caller sent it as
  `data["proxy_server_request"]["body"]`, taken before LiteLLM adds the router settings of
  the key or team to the request. A judged call that reaches the hook without it is
  refused.
- `api_base` and `base_url` in a body are refused by LiteLLM itself (401) before the hook,
  unless a setting of the gateway lifts that.
- A header sent twice reaches the hook as one entry with the last value, so a repeat
  cannot be told apart; a comma list in one header is refused as `invalid_data_class`.
  Either way the value is judged against the declared class and the route class.
- The master key reaches the hook with the role `proxy_admin`, no key alias and no key
  hash; only such a call is spared. A virtual key, of an admin user too, is judged.
- The text completion route (`/v1/completions`) would answer a refusal without the
  headers above, its code only in the message; no feature of the kit needs it, so it is
  not on the route list of module keys.
- The image starts as uid 65532 from 1.112 on (up to 1.110 as root). The outbox, its
  counter, the quarantine and the client key of the audit source are 0600 files of the account that runs
  `papaia-ctl`, which that uid cannot open: the hook would refuse a request and log
  `audit_unavailable` without writing its row. The Compose file therefore sets
  `user: "0:0"` for the gateway, and `tools/tests/test_model_gateway_docker.py` and
  `test_model_gateway_audit_docker.py` run the service with that setting.
- From 1.114 on the spend of ordinary requests is queued in the memory of the process
  unless `general_settings.use_spend_logs_ledger` is `true`. The stack sets it, so every
  request is recorded on the ledger in the gateway's database, as up to 1.113.

Remaining risk: the header is the module's own statement (it can lower the class of a
request within its declared class, never raise it above). Requests of the chat are not
judged, neither with the master key (LiteLLM) nor with the chat's own key (agentgateway). A
route class is the operator's statement about a model. A gateway placed on another node than
the controller of a distributed installation reaches no `papaia-audit` and holds no
certificate there: its rows wait in that node's outbox.

## Revocation and the erasure journal

`papaia-ctl addon uninstall <name>` revokes the module key, and so does every replacement.
Before LiteLLM deletes a key, the core writes one entry of kind `key_revoke` into the
erasure journal `model-gateway` (`$PAPAIA_BACKUP_DIR/erasure-journal/model-gateway.jsonl`,
local copy in `$PAPAIA_CONFIG_DIR/state/erasure-journal/`), in the format of the journal
`identity` (see [lifecycle](./lifecycle.md)). The entry names the key by its id, the
SHA-256 LiteLLM stores, never by the key itself. A journal that cannot take the entry
stops the revocation (and the uninstall) while everything is still in place. The journal
exists with the `lifecycle` profile; without it, keys are revoked without an entry.

A database brought back from an older restore point or snapshot knows a revoked key as a
valid one, and the `.env` from the same point names it. Every `papaia-ctl start`, and so
the start after `restore`, `rollback` and `recover-snapshot`, therefore deletes every key
the journal names before it checks the modules' keys; a module whose key is gone that way
gets a new one and is started again. The journal is read at the backup target and in the
local copy. Each key that was back is one audit row (`model_key_revoked`, reason
`journal_replay`). Until `start` reaches this step, such a key still answers. Without the
`lifecycle` profile nothing names the revoked keys: after a restore, take the key out of
the `.env` of every module (the next `start` revokes the old key and makes a new one), and
delete the keys of modules uninstalled since the restore point in LiteLLM.

When LiteLLM does not answer during an uninstall, the entry is journaled, the key leaves
the add-on's `.env`, and the deletion waits in
`$PAPAIA_CONFIG_DIR/state/model-gateway/pending-revocations.json` (key id and module, no
key) until the next `papaia-ctl start`. All audit rows of one command run share one
correlation id.

Remaining risk: the management calls use LiteLLM's master key inside its container.
`papaia-replay` ([replay.md](replay.md)) deletes in the gateway as well. No management key
of the pinned LiteLLM limited to the deletion routes has been verified, so
`papaia-replay` holds the master key (a copy in
`$PAPAIA_CONFIG_DIR/security/replay/gateway-key`, mode 0600), named as a risk of its own;
it calls three routes and refuses every other path.

## The name of the gateway

The services of the stack and the add-ons send their model calls to
`http://model-gateway:4000`, a name that says what answers there and not which product
(add-on contract generation 32). It is a network alias of the service of
[the gateway that serves](#which-gateway-serves-the-consumers), so it resolves only where the
core gives it: on `papaia-net`, on the network of the RAG system and on the add-on networks
the core attaches the gateway to (`networks.attach`, `networks.isolated`). One service holds
it at a time. The name `litellm` resolves on the same networks: to LiteLLM while it runs, else
to agentgateway.

Services take the address from `PAPAIA_MODEL_GATEWAY_URL` (root `.env`; commented out as
shipped, which means `http://model-gateway:4000`). The core owns the key for add-ons
([architecture.md](architecture.md#keys-the-core-owns)). The chat names the address in its
own configuration, `ai/librechat/librechat.yaml`, and in the speech fragment of the profile
`voice`; an endpoint of an overlay that uses either name counts as the gateway.

**Distributed installations.** An alias does not reach another host. There the services keep
`http://litellm:4000`, which the link between the nodes carries: the bundle of each node
sets `PAPAIA_MODEL_GATEWAY_URL` to it, and the render writes it into the chat's
configuration. A value of your own in the root `.env` is kept. An add-on that attaches the
gateway runs on the gateway's node, as before, and reaches it there under both names; read
the address from `PAPAIA_MODEL_GATEWAY_URL` rather than writing one into a compose file.

What belongs to the product stays on `litellm`: the management API (module keys, erasure of
usage records, the manager's Models & Usage page), its metrics and the public address of its
admin interface.

## Models and keys of your own

Besides the overlay of LiteLLM's configuration, two files under
`$PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/` describe models and keys in a form both gateways
take. `papaia-ctl start` reads them, and a backup carries them. Neither file
holds a key.

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/models.yaml
models:
  - name: team-chat                          # the name a key is limited to
    url: https://inference.example.lan:8443/v1
    model: org/model-name                    # what the server calls it; default: `name`
    key: INFERENCE_HOST_API_KEY              # a variable of ai/litellm/.env, or left out
    type: chat                               # chat, embedding, rerank, transcription, speech
    class: confidential                      # the highest data class of the route
    context: 32768
    features: [tools]
    price:                                   # per one million tokens, see "Prices"
      input: 0.15
      output: 0.60
```

These are all the fields; another one stops the render, and so does a key named twice in one
mapping (of `keys.yaml` too). `key` is the **name** of a variable:
`MODEL_KEY_<NAME>` for a model server inside the installation, `INFERENCE_HOST_<NAME>` for a
[declared inference host](#an-inference-host-of-your-own), `TEST_HOSTED_<NAME>` for the hosted
test model, and `LOCALAI_API_KEY` or `VOICE_API_KEY` for the stack's own servers. A variable
goes only where it belongs, and the render stops for any other `url`, whichever gateway runs:
`MODEL_KEY_<NAME>` to a server inside the installation, `INFERENCE_HOST_<NAME>` and
`TEST_HOSTED_<NAME>` to one outside it, `LOCALAI_API_KEY` to LocalAI (`localai`, or
`host.docker.internal` for the native one) while the profile `localai` runs, `VOICE_API_KEY`
to `speaches` or `chatterbox` while the profile `voice` runs. The render
treats an entry like one of the LiteLLM overlay: the data class, the aliases
(`PAPAIA_DEFAULT_*`) and the rules of an outside route apply. A name is defined once: the
render stops for a name the file holds twice, one another layer defines and one starting with
`papaia-`. A model LocalAI's list generates gives way to an entry of the same name.

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/keys.yaml
keys:
  - name: report-tool                        # lower-case letters, digits, hyphens
    models: [team-chat]
    class: internal                          # optional
```

A key of this file is one of **agentgateway** for a tool of your own. `papaia-ctl` makes it at
the first render and writes it to `$PAPAIA_CONFIG_DIR/ai/agentgateway/secrets/operator/<name>`
(mode 0600). Removing the line and running `papaia-ctl start` revokes it, also
while the profile `agentgateway` is off: its id is recorded in
`$PAPAIA_CONFIG_DIR/state/model-gateway/revoked-keys.json`, which `restore` leaves as it is,
and with the profile `lifecycle` in the [erasure journal](#revocation-and-the-erasure-journal).
A recorded key is not accepted again; a name that returns gets a new one. A file that is
missing, empty, only comments or `keys:` with nothing after it revokes nothing: the gateway
accepts none of its keys until the list is back, and the render says so; to revoke all of
them, leave the file with `keys: []`. `state/` is in no
backup: after the loss of the host without the erasure journal, a key file restored from an
older backup holds its keys again. It is judged by the class guard like a module's key:
with `class`, a request above that class is refused; without it, a request counts as the
highest class unless it names a lower one in `x-papaia-data-class`. It cannot call the speech
and transcription routes, and it has no budget. A tool inside the installation reaches port
4000 on `papaia-net`; one outside uses [the public address](#the-public-address), while
agentgateway serves the consumers. LiteLLM does not know these keys.

### Prices

`price` says what a model costs: `input` and `output`, each per **one million tokens**, both
optional. A price is a number of 0 or more with at most six decimal places; a negative value,
a text or another field below `price` stops the render, which names the entry and the field.
A side left out is charged as 0, so an embedding model needs `input` alone. A model without
`price` has no price, which is not the same as a price of 0.

The render hands the prices to the gateway that serves: LiteLLM counts them per single token
(`input_cost_per_token`, `output_cost_per_token`), agentgateway in its cost catalog
(`config.modelCatalog`), and it records the cost of each request in the `cost` column of its
[request log](#usage-and-personal-data), still without contents. Costs set in the overlay of
LiteLLM's configuration (`litellm_params` or `model_info`) are carried to agentgateway the
same way. A changed price applies after `papaia-ctl start`; recorded costs stay as they are.
A model under an alias costs what the model costs.

The price of the file is what a request costs, also where the provider names a total of its
own in the answer (OpenRouter, an upstream LiteLLM proxy): while a model has a price, the
render sets LiteLLM's `litellm_settings.custom_pricing_overrides_provider_returned_cost`; the
overlay can set it to `false` to take the provider's total instead. agentgateway counts from
its catalog only.

Neither gateway converts currencies: the amounts are in the currency of the installation,
USD unless the operator sets another one with `papaia-ctl settings set models.currency EUR`
(a label; `settings unset models.currency` brings USD back). papaia-manager reads the prices
of the served models from agentgateway with its read key
([management](#management-and-metrics)), from LiteLLM with `/model/info`.

### Change the models in the browser

papaia-manager changes the same files with the core's commands, which check a change with the
rules of the render before anything is written (`python3 -m lib.cli`, the way the manager
calls the core):

| Command | What it does |
|---|---|
| `model-config-show` | the models served, their origin, class and price, the default models, the declared servers, the currency and a waiting change with the entries it proposes (never a key), as JSON |
| `model-config-check --request=FILE` | checks a change against a private copy of the files and writes nothing |
| `model-config-apply --request=FILE --requested-by=PERSON` | the same checks, then writes |
| `model-config-approve --id=ID --approved-by=PERSON` | a second person applies a waiting change |
| `model-config-reject --id=ID --rejected-by=PERSON` | drops a waiting change |
| `model-config-revert --id=ID --requested-by=PERSON` | brings back what the last applied change replaced, without a second person: it is for a change whose apply job failed |

The request is a JSON file (`papaia.model-change/1`) with the `revision` of `show` and, as
needed, `set` (whole entries of models.yaml), `remove`, `defaults` (`chat`, `structured`,
`embedding`, `rerank`), `trust` (servers to declare in `PAPAIA_MODEL_TRUSTED_ENDPOINTS`) and
`provider_key_for`, the entry that takes the key in the variable
`PAPAIA_MODEL_PROVIDER_KEY`. The command stores that key in `ai/litellm/.env` under a variable
it picks (`INFERENCE_HOST_<NAME>` outside, `MODEL_KEY_<NAME>` inside the installation) and
never shows it. A stored key is used only for the scheme, host and port it serves already;
another address needs the key again. A refused change (exit 3) writes nothing and names
entry, field and a fixed code; so is a change that would name a data class the route cannot
take (plain http, a hosted test model, a name `PAPAIA_MODEL_DATABASE_ROUTES` declares). A
change cannot add a model under such a name, and never removes a name from the variable.

**A change cannot point the gateway at the installation's services or networks**
(`inside_installation`). A server it names, with `url` or `trust`, is one of the model servers
of the stack or one outside the installation. Refused are a loopback, link-local, metadata,
unspecified or multicast address, a name without a domain or under `.localhost` or
`.docker.internal` (the native LocalAI's address excepted), a number written as a name, and an
address in `PAPAIA_SUBNET_POOL` or in a Docker network of the installation. A server of the
LAN stays possible: it is declared with `trust`, which opens exactly its address and port at
the egress proxy. The host's own address in the LAN is such an address too, so a port published
there can be declared; list the host under
[protected hosts](egress.md#protected-hosts-operators) to keep the gateway away from it. An
entry written into the file by hand stays editable while a change leaves its address be.

While `approvals.four_eyes` is on, `apply` records the change and another person approves
it. Entries in `models.yaml` that a change leaves alone keep their text, comments included;
`check` names the entries whose comments are dropped. Every change writes one audit row per
object with the person given. After `apply` and `revert` the change takes effect with the
next start of the gateway (`papaia-ctl start`, the manager's job for its settings).

## agentgateway

The profile `agentgateway` starts [agentgateway](https://agentgateway.dev). `setup` adds it
where agentgateway [serves the consumers](#which-gateway-serves-the-consumers). On an
installation on LiteLLM it can also run beside it without serving anyone, to try it with the
same models and keys: add `agentgateway` to `COMPOSE_PROFILES` in `$PAPAIA_CONFIG_DIR/.env`
and run `papaia-ctl start`; to stop that, run `papaia-ctl stop`, take it out again and run
`papaia-ctl start`. A [distributed installation](distributed.md#the-model-gateway) runs one of
the two, never both. In a checkout between two
releases, whose bill of materials does not list the images of this profile yet, `start`
refuses them ([compatibility.md](compatibility.md)); `papaia-ctl start --insecure-images`
starts without the image check.

| Service | What it does | Networks |
|---|---|---|
| `agentgateway` | checks the key, asks `model-guard`, sends the request to the model | `papaia-net` (port 4000 models, 15001 management, 15002 administration UI and [the public address](#the-public-address), 15022 metrics), `papaia-model-db-net` and the three internal ones below |
| `agentgateway-db` | PostgreSQL with the request log ([usage and personal data](#usage-and-personal-data)) | `papaia-model-db-net`, `papaia-replay-usage-net` (with `papaia-replay`) |
| `agentgateway-db-maintenance` | keeps the roles of the database, deletes rows older than the retention | `papaia-model-db-net` |
| `model-guard` | the platform halt and the class guard | `papaia-model-guard-net` (with the gateway alone), `papaia-audit-ingest-net` |
| `model-gateway-prometheus` | collects the metrics | `papaia-model-metrics-net` (with the gateway alone) |
| `papaia-memory-gateway` | the memory of a person, with the profile `memory` ([memory.md](memory.md#behind-agentgateway)) | `papaia-memory-gateway-net` (with the gateway), `papaia-memory-processor-net` (with `papaia-memory`) |

Behind the edge no service publishes a host port; with direct port access the port of the [administration UI](#administration-ui) alone is published, which is also [the public address](#the-public-address) of the models. No add-on may attach one of these services.

The gateway signs in to its database with a role that `agentgateway-db-maintenance` sets up, so
`start` waits for that service before the gateway. It does not depend on it beyond that: once
the role is set up, the gateway starts and serves models also while the service is unhealthy.
`start` then takes a few minutes longer, `doctor container_health` reports the service, and rows
are neither deleted after the retention nor deleted again after a restore.
The service runs as the owner of the configuration directory, whatever `UID` names in `.env`.

### Keys and models

`render` writes the gateway's configuration from LiteLLM's rendered one, and the module
keys are the ones `model-keys-sync` made: a module sends the same key to either gateway.
The configuration holds the SHA-256 of each key, never the key; a provider key reaches the
gateway as a variable of its container. Every key is limited to the models of its module,
and the master key of LiteLLM is not a key of agentgateway. A key that is revoked or
replaced counts at once, without a restart. When those files cannot be written again after a
revocation or a rotation, the command warns, and the gateway keeps the keys it had until the
next `papaia-ctl start`. On a distributed installation with agentgateway on another node than
the controller, `start`, `node sync` and the commands that make or revoke a
key hand the node the new files, and so does a `start --node` of another node. Where the node
cannot take them, the command warns and names the node, which accepts the keys it had until
`papaia-ctl node sync <node>` or `start`.

A new key and a new model work as soon as the command that made them ends. agentgateway loads
its changed configuration by itself; where no change of a file reaches a container, as with
`$PAPAIA_CONFIG_DIR` on a Windows drive, the command waits ten seconds and then restarts the
gateway, which ends the requests in progress. A configuration the gateway would refuse
restarts nothing, and the command warns. `papaia-ctl doctor model_gateway` fails while the
gateway has not loaded the configuration on disk. On a distributed installation that check
runs on the gateway's node; restart the gateway's container there when it fails.

`render` also makes keys for the consumers that used the master key: two for the chat, one
for conversations and one for speech, one for the chat's file search, one for the reranker
and one for the knowledge map (`$PAPAIA_CONFIG_DIR/ai/agentgateway/secrets/`), each with
only the models it is for. They are not judged by class, as the master key is not, and are
for callers inside the installation: [the public address](#the-public-address) refuses them. The
services get them while agentgateway serves; on LiteLLM nothing changes for them. The knowledge
map also gets a model its key may use while `KM_EMBEDDING_MODEL` is not set: `papaia-embed`
where that model is inside the installation, else its default `nomic-embed-text` if that is
served, else another embedding route inside. A value of your own is never changed. The map sends
questions of persons, so no route to an outside provider is chosen for it (one you named
`nomic-embed-text` is used as before): the map then ranks by words only, and `papaia-ctl doctor
model_gateway` says so and names the route to set as `KM_EMBEDDING_MODEL` in
`ai/knowledge-map/.env`. With that value the questions go to the provider.

agentgateway serves the models LiteLLM's configuration holds, the
[files of your own](#models-and-keys-of-your-own) included. `render` names each model and
setting agentgateway leaves out. Of a name with several deployments it uses the first one.
Fallbacks, group aliases and per-model parameters such as rate limits are not applied. A
`response_format` of a model is a default, as for LiteLLM: what the client asks for wins. A
`$` in it, as in a JSON schema, stays a `$`. A model takes its key from the variables listed
for the model file only, each only where it belongs as there. A model an add-on brings takes
no key from a variable. A model that names a variable it may not take is left out.

**Outside the installation.** A model of a declared inference host and the hosted test model
are reached through `papaia-egress`, from an internal network of their own
(`agentgateway-egress`); the internal targets opened for `litellm` count for agentgateway
too. For a declared host agentgateway trusts the public roots and the company roots of the
installation's trust bundle ([pki.md](pki.md)).

### Without LiteLLM

The arrangement of a new installation; `setup --enable-litellm=false` makes it on one that
switched.

- `papaia-ctl` makes the module keys itself. A key LiteLLM made stays (`sk-` and at least 22
  characters; a shorter value in a module's key setting is replaced); LiteLLM deletes the
  ones revoked meanwhile when it runs again.
- [Person requests](person-requests.md) do not reach LiteLLM's database while it is off:
  switch it on for them.
- The models come from the rendered configuration, so the settings of
  `$PAPAIA_CONFIG_DIR/ai/litellm/` (provider keys included) and its overlay stay in use.
- Models added in LiteLLM's Admin UI, the keys, teams and budgets made there and LiteLLM's
  usage history are not taken over, and `PAPAIA_MODEL_DATABASE_ROUTES` lists no route.

#### Taking over models and keys

**Before** you switch LiteLLM off, ask it what it holds in its database:

```
papaia-ctl model-gateway migrate-report > migrate-report.yaml
papaia-ctl model-gateway migrate-report --write
```

The report is a proposal for the model file, with what cannot be moved, the keys and teams
made in the Admin UI and the routes agentgateway leaves out in its comments. Without
`--write` it changes nothing. LiteLLM gives it no key value. Of an address it writes the
host, the port and the usual paths of a model API; another path, and a model name in the form
of a key, are left out as `$LEFT-OUT`, which you put in yourself. Read the report before you
pass it on: names are written as they are stored.

`--write` puts the models and keys that can be taken over into
[`models.yaml` and `keys.yaml`](#models-and-keys-of-your-own), with their prices, and says
what became of each:

- A model is checked by the rules of a [change in the browser](#change-the-models-in-the-browser),
  the four-eyes rule included, and left out with the reason when it breaks one. A server
  outside the installation that is not declared is declared only with `--declare-servers`.
- While LiteLLM still holds a model, `PAPAIA_MODEL_DATABASE_ROUTES` names it: the command
  adds a model that is not named there with `internal`. A model named in both places takes
  the lower class. Remove the name once you have deleted the model in LiteLLM.
- A model's **server key** is not written, because LiteLLM gives none out: set it for the
  model before you delete it in LiteLLM.
- A key gets the name from its alias, in the characters a name takes, and the models it had
  that agentgateway serves; a key for all models gets all of those. After the next `start`
  its new value is in `$PAPAIA_CONFIG_DIR/ai/agentgateway/secrets/operator/<name>`: give it
  to whoever held the old one. Budgets, rate limits and expiry dates are not taken over; a
  blocked or expired key is left out. The key of a team gets no more than the team allows,
  and is left out when that cannot be told; a personal key gets no more than its user allows.
  Of two aliases that give the same name, the first is written and the other named.
- What is in the files already stays as it is, so the command can be run again.

Delete the models in LiteLLM's Admin UI once the files hold them and each has its server key.
The upgrade does not move an installation without a yes while LiteLLM's database holds one.

### Checks

agentgateway asks `model-guard` before it sends a request on. It applies the platform halt
([halt.md](halt.md)) and the class guard as described under
[Refusal above the route class](#refusal-above-the-route-class), with the same audit rows,
written into the same outbox as LiteLLM's. Its answer has the code in `error.code` and in
the header `x-papaia-error-code`. Besides the codes of the class guard it refuses with:

| Case | Status | Code |
|---|---|---|
| the key is not in the guard's key file | 403 | `unknown_key` |
| the guard's key file is missing or unreadable | 503 | `key_file_unavailable` |
| a method or path the key's module does not use | 403 | `route_refused` |
| a body the guard cannot read, or a compressed one | 400 | `invalid_request` |
| the check itself failed | 503 | `guard_unavailable` |

A body over 32 MiB is refused by agentgateway itself with `413`, without a code; the
guard's own limit of 64 MiB (`413 request_too_large`) is not reached behind it.

A request that carries an unversioned path such as `/chat/completions` is rewritten to
`/v1/...`; the query string is dropped on every route.

The log lines of the gateway carry neither the message of an error, nor the path the client
sent, nor its `User-Agent`: all three can quote what the client sent. The path is logged as
rewritten, without a query string.

### What reaches a provider

Of a client's headers only `content-type`, `content-length`, `content-encoding`, `accept`
and `accept-encoding` are sent on, and the gateway adds the provider's `authorization`. The
headers of the memory, the class and correlation headers, cookies, further credentials and
the `x-forwarded-*` headers are removed by name as well: that second list applies even
where the first one cannot be evaluated.

### Management and metrics

Port 15001 answers these requests with the manager's read key
(`$PAPAIA_CONFIG_DIR/ai/agentgateway/secrets/manager-read-key`, sent as
`Authorization: Bearer`): `GET /api/runtime`, `GET /api/config/resources/llm.model`,
`POST /api/logs/analytics/summary` and, while a model has a [price](#prices),
`GET /papaia/prices`:

```json
{"format": "papaia.model-prices/1", "currency": "USD",
 "models": {"team-chat": {"input": "0.15", "output": "0.6"}}}
```

It lists every served name with a price, aliases included, per one million tokens; a name it
does not list has no price. Port 15022 answers `GET /metrics` with a key of its own,
which `model-gateway-prometheus` uses. There is no usage page of papAIa for agentgateway; the
analytics request reads the request log below.

### Administration UI

Port 15002 serves the administration UI of agentgateway: its configuration, the request log
and its analytics. It is read-only: the configuration is the one `render` writes, and neither
the UI nor its API changes anything. While agentgateway serves the consumers, the same port
takes model calls with a key ([the public address](#the-public-address)).

| | |
|---|---|
| Address | `AGENTGATEWAY_PUBLIC_URL`, derived by `papaia-ctl setup`: `https://agentgateway.<domain>` behind the edge or an external proxy, `PAPAIA_HOST` with `AGENTGATEWAY_EXT_PORT` (8201) with direct port access |
| Sign-in | the realm of the bundled Keycloak, client `agentgateway` |
| Who gets in | holders of the realm role `agentgateway-admin`, which is part of `papaia-admin`. Anyone else who signs in is refused |

#### Who may change models

Models are not changed here: the notice of the UI says so and names the place and the role
([ADR 0056](adr/0056-change-models-in-papaia-manager-and-keep-agentgateways-ui-read-only.md)).

| Realm role | What it allows | In `papaia-admin` |
|---|---|---|
| `agentgateway-admin` | read this UI: configuration, request log, analytics | yes |
| `agentgateway-editor` | change the models, provider keys, prices and default models on the page of papaia-manager | **no**: it is given to a person on purpose |

Give the role in Keycloak (realm `papaia`, the user, "Role mapping"); it applies with the next
sign-in. An administrator of the realm can give it to their own account: it separates the
task, it does not bar `papaia-admin` from it. `papaia-ctl start` adds the role to the realm of
an installation from before. What a holder can and cannot change is in the ADR; every change
needs the second person while `approvals.four_eyes` is on and is in the audit log. Without
papaia-manager, models are changed in [`models.yaml`](#models-and-keys-of-your-own).

The UI is configured only while all of it can work: the bundled Keycloak, an address, the
client's secret and the signing keys of the realm. `start` fetches the keys once Keycloak
answers and writes them to `$PAPAIA_CONFIG_DIR/ai/agentgateway/config/ui-keys.json`; the
gateway checks ID tokens against that file and asks Keycloak for nothing while it serves
models. After the realm's keys changed, run `papaia-ctl start`. `papaia-ctl doctor
agentgateway_ui` names what is missing while the UI is off. With an external identity
provider it stays off.

On an existing installation `papaia-ctl upgrade` derives the address and generates the
client's secret; after updating a checkout by hand, run `papaia-ctl setup` once.

The analytics and the request log name a person by the pseudonym below, and hold no content.

### Usage and personal data

agentgateway keeps one row per model request in its own PostgreSQL (`agentgateway-db`,
volume `agentgateway-postgresql`). A row holds metadata only: the time, duration and HTTP
status, the module of the key and the key's id, the route, the model asked for and the one
that answered (as the provider names it), token counts and, for a model with a
[price](#prices), their cost, the internal address of the caller, and, for a request that
failed, the reason code of the gateway (`InvalidRequest`, ...). It
holds no prompt, no answer, no tool arguments, no error message, no URL and no
`User-Agent`, and of the request method only a method of HTTP. A trigger in the
database (`src/ai/agentgateway/db/scrub.sql`) rewrites every row before it is stored, so
this does not depend on the gateway's settings. `doctor model_usage` fails when the trigger
is missing. The gateway's container log holds no request path, method, `Host`,
`User-Agent` or error message either.

**The person is a pseudonym.** A request that sends the `user` field (the chat does, with
the account id) is logged under the HMAC-SHA-256 of that value with a key of the
installation (`$PAPAIA_CONFIG_DIR/ai/model-guard/pseudonym-key`, made once by `render`).
`model-guard` computes it; the value itself is not stored. A request without `user`, as
every module's, names no person. The same pseudonym stands in the gateway's container log,
which rotates at 5 x 10 MiB. Without the key no row can be matched to a person again: a
backup carries it with the configuration.

**Retention.** `agentgateway-db-maintenance` deletes rows older than
`PAPAIA_MODEL_USAGE_RETENTION_DAYS` (default 90, 1 to 3650) once an hour while the profile
is on. While it is off the database stays on its volume and nothing is deleted from it;
`doctor model_usage` warns about that.

**Access and erasure.** `papaia-ctl person export` adds the rows of the person with every
column, and `person erase` deletes them, computing the pseudonyms of her `sub`, chat account
ids and mail address ([person-requests.md](person-requests.md#the-core-services)). While the
profile is off but the log exists, both name it as not covered. While `librechat` is off the
chat account ids are not known; where the chat ran beside the log at some time (noted in
`$PAPAIA_CONFIG_DIR/ai/model-guard/chat-beside-request-log`, written by `start` and part of
a backup), both name the rows under them as not covered.

**Ledger of erasures.** Each erasure keeps the pseudonyms it worked on, with its time, in
`$PAPAIA_CONFIG_DIR/state/model-usage/erased.json` (folder 0700, file 0600; no id in clear).
`agentgateway-db-maintenance` mounts that folder read only and, when the stack starts and
once an hour after that, deletes the rows under such a pseudonym that were completed up to
the erasure. That covers rows a restore brings back, a deletion that failed or could not run,
and an erasure made while the profile was off (with `litellm` on): the rows go once the
profile is on. Rows completed after the erasure stay. A later erasure drops entries older
than the retention. `restore` leaves `state/` as it is. A damaged ledger fails `person
export` and `person erase`, and `doctor model_usage` names the file, also while the profile
is off. It is in no backup: repair it, or move it aside; the pseudonyms it held are then no
longer deleted again after a restore.

Its limit: the ledger is on the host and in no backup. After the loss of the host, erasures
made after the restore point are applied by the start gate alone ([replay.md](replay.md)),
and rows under a chat account id that the restored chat database no longer holds stay until
the retention deletes them.

**Restore.** The database volume and the configuration go back together. Erasures recorded
after the restore point are applied again by the start gate
([replay.md](replay.md)); a restore of the request log without Keycloak's database, or
without the chat's while `librechat` is on, is refused while such an erasure exists, as for
the chat data ([lifecycle.md](lifecycle.md)).
The request log is restored only by a release whose `papaia-replay` can apply those
erasures to it; [replay.md](replay.md#request-log-of-agentgateway) says what other releases
refuse.

**Operation.** When the database does not answer, model calls go on and their rows are
lost; the analytics request answers with an error. agentgateway needs the database to
start: while it is down, a gateway that is restarted exits and is started again until the
database answers.

Checking it: send a request with a unique marker in the prompt and in tool arguments
through a module key, then search a dump of the database (`pg_dump` in `agentgateway-db`)
and `docker logs` of `agentgateway`, `model-guard` and `agentgateway-db` for the marker;
there is no hit. The test `tools/tests/test_model_usage_docker.py` does this with the pinned
images. `doctor model_gateway_content` fails when the rendered
`ai/agentgateway/config/config.yaml` sets the logs, the request log or the person of a row
otherwise than `render` does, or holds a setting under `config` or `llm.policies` that `render`
does not write.

## No stored contents

The shipped configuration, and every render, carries:

```yaml
general_settings:
  store_prompts_in_spend_logs: false   # spend logs: counts, never prompt or answer
litellm_settings:
  turn_off_message_logging: true       # no messages or responses to any logger
  redact_user_api_key_info: true       # no key or user details in logs and callbacks
  callbacks:                           # none of them passes on a request body
    - "prometheus"                       # counts for /metrics
    - "papaia_hooks.papaia_listing_filter"
    - "papaia_hooks.papaia_person_memory"  # adds the memory of the person (ADR 0052)
    - "papaia_hooks.papaia_platform_halt"  # see halt.md
    - "papaia_hooks.papaia_class_guard"    # see "Refusal above the route class"
```

The render registers these five itself, in this order, so the list does not depend on the
layers. The shipped `ai/litellm/config.yaml` lists four of them: `upgrade` checks that file
with the allowlist of the installed release, which refuses `papaia_person_memory` as a
callback it does not know.

The render refuses any layer (fragment or overlay) that changes one of these settings or
registers another callback (`callbacks`, `success_callback`, `failure_callback`,
`service_callback`, ...), since a logging callback would ship request contents to a third
place. It also refuses `litellm_settings.set_verbose: true` and `LITELLM_LOG=DEBUG` in
`ai/litellm/.env`, the settings that print request bodies to the log; response caching
(`litellm_settings.cache` or `cache_params`) of any type but `local`, since a Redis, S3,
disk or semantic cache keeps prompts and answers beyond the process (the proxy's default
type is Redis); and `general_settings.alerting`, which sends request details to a third
place.

Two functions LiteLLM 1.115 adds would keep contents in the gateway's database: the new
chat (its conversations) and artifacts (pages that can be shared). The shipped file sets
`general_settings.enable_new_chat_ui` and `general_settings.artifacts_enabled` to `false`, and
LiteLLM lets the file decide over a value of its database, so an administrator cannot turn them
on in the Admin UI or through the API: LiteLLM refuses the change of `artifacts_enabled`, and it
saves one of `enable_new_chat_ui` without effect while the file holds the key. The routes
`/v1/litellm-chat/...` and `/artifact/...` answer 404. The render does not check these two
settings: an overlay of `ai/litellm/config.yaml` can set them, which is the operator's decision.
The older chat page of the Admin UI has a switch of its own (`enable_chat_ui`) and is not
covered.

What the gateway keeps: per request one spend-log row (`LiteLLM_SpendLogs`) with the key
id, the alias, token counts and the cost. Modules never send the `user` field, so their
rows name no person and their usage is counted per module key.

The chat does send `user`: its account id. For its requests the gateway keeps the account
id in the spend-log row (`end_user`), a daily sum per end user
(`LiteLLM_DailyEndUserSpend`) and an end-user record with the usage sum.
`papaia-ctl person export|erase` reads the usage sum of the person's end users
(`GET /customer/info` for her `sub`, chat account ids and mail address) and deletes the
end-user records (`POST /customer/delete`), through the management connection inside the
gateway's container; no other route is added (see
[person-requests.md](person-requests.md#the-core-services)). That erase does not reach the
spend-log rows and the daily sums: they keep the chat account id (counts and cost, no
content) for as long as the gateway database, since no retention period is set. The
erasure names them `not erased` and as not checked, until an erase path for them is
countersigned (proof MN-17). The gateway's container log also holds the chat account id;
it rotates at 5 x 10 MiB. `doctor model_gateway_content`
fails when the rendered configuration or `ai/litellm/.env` breaks one of the settings
above, so a usage record never holds content.

Checking it: send a request with a unique marker through a module key, then search the
LiteLLM database (`pg_dump --data-only` and the data directory of `litellm-postgresql`)
and `docker logs` of LiteLLM for the marker; there is no hit. The test
`tools/tests/test_model_gateway_docker.py` does exactly this with the pinned images.

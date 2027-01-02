# Code sandbox

Persons of the workplace can have a model calculate and analyse data by running code: the
code runs in a container of the core, and the person sees what it printed and downloads the
files it wrote ([ADR 0061](adr/0061-run-model-written-code-in-a-sandbox-without-privileges.md)).
The same server creates PDF, Word and Excel files, also from the installation's templates, and
compares two documents. The chat (`librechat`) is not offered it. It is off until the operator switches it on.

## Switch it on

    papaia-ctl setup --sandbox               # --no-sandbox switches it off
    papaia-ctl start

| Service | What it does | Network |
|---|---|---|
| `mcp-sandbox` | checks the person, records the audit, holds the files of the conversations in memory | the workplace, the identity provider, the audit |
| `papaia-sandbox-executor` | runs the code, one run per container | none |

The image of the executor holds Python and the libraries for data work and is large (about
500 MB). The workplace is told which catalog entry runs code (`WORK_SANDBOX_SERVER`).

## Offer it to persons in the workplace

1. The operator releases the workplace to exchange a person's token for the server:

       papaia-ctl pairing approve --client=papaia-work --audience=mcp-sandbox --effects=rx
       papaia-ctl start

   `rx` is read and check: it covers running code without a network and the files of a
   conversation. Code with a network is a write (`rwx`, see [Network](#network)).
2. A workplace administrator approves the server `sandbox.code` and its tools
   (`/admin/integrations`).
3. A person with the realm role `work-user` uses it in a conversation.

## Tools and files

The server is `https://mcp-sandbox:8443/mcp` (audience `mcp-sandbox`), the catalog entry and
the input schemas are in [exposes.yaml](../src/ai/sandbox/exposes.yaml).

| Tool | Effect | What it does |
|---|---|---|
| `run_code` | read | run Python without a network; returns what it printed and the files it wrote |
| `run_code_online` | write | the same with the released hosts; listed only while some are released |
| `list_files` | read | the files of the conversation |
| `list_templates` | read | the [templates](#document-templates) of the installation |
| `create_document` | read | write a PDF, Word or Excel file into the conversation |
| `compare_documents` | read | what was added, removed and changed between [two documents](#compare-two-documents) |
| `describe_access`, `check_access` | read, check | what the caller may do |

Files go in and out over HTTPS on the same server, with the same token:

| Request | Meaning |
|---|---|
| `POST /files?name=<name>` | the body is the file; `X-Papaia-Data-Class` names its class, without it the highest |
| `GET /files` | the files of the conversation |
| `GET /files/<file_id>` | one file, always as an attachment |
| `DELETE /files/<file_id>` | remove one |

The calling service names the conversation: `X-Papaia-Session` on `/files`,
`_meta["papaia/session"]` in a tool call. It is not a tool argument, so a model cannot choose
it, and files are kept per person and conversation: the same conversation name of another
person holds other files.

A call that lists the files it expects (`_meta["papaia/files"]`) answers `files_expired` when
one of them is gone, instead of running without it.

## Document templates

The operator puts the templates of the installation into
`$PAPAIA_CONFIG_DIR/sandbox/templates/`, readable for everyone (mode `0644`); `start` makes
the folder, and the gateway sees a change at the next call, without a restart. A template is
`<id>.docx`, `<id>.xlsx` or `<id>.pdf`; the `id` is lower case letters, digits, `-` and `_`.
An optional `<id>.yaml` beside it describes it for the model. The model does not see the
file, so name its placeholders in `description`; `create_document` says which stayed unfilled.

    title: Angebot
    description: Angebot an Kunden. Platzhalter kunde, datum, nummer.
    # PDF only: the area left free around the content, in millimetres.
    margins_mm: {top: 50, bottom: 30, left: 25, right: 20}

| Format | What the template gives | Placeholders |
|---|---|---|
| Word | the whole file: letterhead, headers, footers, styles; the content goes where a paragraph holds `{{content}}` alone, else to the end | `{{name}}` in the text, headers and footers |
| Excel | the whole workbook; rows are appended to a sheet of the same name | `{{name}}` in cells; a cell that holds only a placeholder takes a number as a number |
| PDF | a letterhead under the pages: its first page under the first, its second (if any) under the others | none |

A value of the model is written as text: it never becomes a formula. Every person with the
server can use every template, so put nothing into one that not all of them may see.

Limits: Excel templates lose pictures, charts and shapes the spreadsheet library does not
keep, so check a new template once. A Word template must be a `.docx` (not `.dotx`).

## Compare two documents

`compare_documents` takes two files of the conversation (PDF, Word, plain text) and returns
the passages that were added, removed and changed, with the changed words, and a Word file
that marks them. Paragraphs are compared; where a PDF is involved, sentences, because a PDF
has no paragraphs.

- A scan without a text layer cannot be compared (no text recognition here).
- The text of the body and its tables is compared. Headers, footers, footnotes, comments,
  pictures, SmartArt, charts, WordArt, embedded objects, the targets of links, the automatic
  numbers of lists, the state of old form fields and formatting are not. Page headers and
  page numbers of a PDF are part of its text and can show up as differences.
- Equations are compared only in part: their characters, and of their layout what tells a
  fraction, a power, an index or a root apart. Grouping, default brackets and other layout
  are not, so two different equations can read alike. `notes` names every file with
  equations: check them in the document itself.
- A Word file can hold a place twice, for different programs (alternate content). Where the
  two read differently, both are compared and `notes` names the file: look at those places in
  the document itself. A file with imported content (`altChunk`) is refused; saving it once
  in a word processor takes the content in.
- The answer to the model holds as many changes as fit (`truncated` says when more exist); the
  Word file holds all of them.

Both document tools run the sandbox's own programs on the files, under the same limits as
code and never with a network.

## Files are not stored

The files of the conversations are held in the memory of `mcp-sandbox`: nothing is written to
disk or backed up. They are gone after `SANDBOX_FILE_TTL_MINUTES` without use, when the store
is full (the conversation unused the longest goes first) and at every restart. A person
keeps a result by downloading it.

## Data classes

A run's result and the files it wrote carry the highest data class among the files of the
conversation, `internal` without files. The gateway refuses a call whose
`X-Papaia-Route-Class` is below that class or unknown, and `run_code_online` while a file of
the conversation is above `internal` (`PK-CLASS-001`).

## Network

By default a run has no network: the executor's only interface is loopback, and the run may
not open a socket. To let code reach hosts, name them in the root `.env` and run `setup` and
`start`:

    SANDBOX_NETWORK_ALLOW=api.example.org,files.example.org:8443

A host without a port means port 443. Names of the stack's own services, single labels and
the Docker host are refused. Then:

- the tool `run_code_online` appears; it is a write, so the workplace asks the person before
  each call, and the pairing needs the effects `rwx` (a second approver where writes require
  one);
- its traffic leaves only through `papaia-egress` ([egress.md](egress.md)), which tunnels to
  the listed hosts and ports, refuses internal addresses and records each connection. Code
  finds the proxy in `HTTPS_PROXY`; a plain `http://` request or another protocol without
  the proxy's `CONNECT` does not pass;
- `run_code` stays without a network.

Code with a network can send what it was given to a listed host. List hosts you would let
the conversation's content reach.

## Limits

Set in the root `.env`; empty keeps the default. `papaia-ctl start` applies a change.

| Setting | Default | Meaning |
|---|---|---|
| `SANDBOX_EXECUTORS` | 2 | executor containers, and so runs at the same time |
| `SANDBOX_TIMEOUT_SECONDS` | 60 | time of one run |
| `SANDBOX_MEMORY_MB` | 1024 | memory of one executor, its work directory included; at least `SANDBOX_DISK_MB` + 2 × `SANDBOX_SESSION_MB` + 256 |
| `SANDBOX_CPUS` | 1 | processors of one executor |
| `SANDBOX_DISK_MB` | 256 | size of the work directory of a run |
| `SANDBOX_MAX_FILE_MB` | 20 | one file, in and out |
| `SANDBOX_SESSION_MB` | 100 | files of one conversation (and at most 50) |
| `SANDBOX_STORE_MB` | 256 | all files held; one person at most half |
| `SANDBOX_GATEWAY_MEMORY_MB` | 768 | memory of `mcp-sandbox`, above `SANDBOX_STORE_MB` |
| `SANDBOX_FILE_TTL_MINUTES` | 240 | how long an unused file is kept |
| `SANDBOX_CALLS_PER_MINUTE` | 30 | runs of one person per minute |

A run prints at most 24 KiB of output and 8 KiB of errors (the start and the end are kept),
returns at most 20 new or changed files and has at most 128 processes. Each executor can use
its `SANDBOX_MEMORY_MB` at once: plan `SANDBOX_EXECUTORS` times that.

The places a run can write to also bound the number of files and folders: 16384 in the work
directory, 4096 in `/tmp` and 1024 in `/dev/shm`. One person's runs take at most all
executors but one at the same time, so that another person finds one free; a further run
waits briefly and is then refused (`PK-RATE-001`). With a single executor one person can
keep it busy.

## What it protects against

Code written by a model is treated as hostile: it may follow instructions planted in a
document or a page. It finds no secret, no configuration, no file of another person or
conversation, no network unless released, and no service of the stack; no process it starts
and no file it writes survives the run; time, memory, processes and disk are limited by the
kernel.

It does not stop two runs that are written to talk to each other through what the kernel
counts, or through timing: the process and file numbers of an executor go on from one run to
the next.

It does not protect against a flaw of the Linux kernel, which the executor shares with the
host, or against side channels of the processor, and it says nothing about whether a result
is correct. An operator who needs a second kernel between can run the executor with a runtime
such as gVisor or Kata Containers (a Compose override that sets `runtime:` for
`papaia-sandbox-executor`; not tested by this project). The details are in the ADR.

No Docker socket, no privileged container and no added capability is involved.

## Audit and halt

`mcp-sandbox` delivers its rows to `papaia-audit` as the source `mcp-sandbox`: who ran or
moved what, when and with which result, without code, file names or content. During a halt
([halt.md](halt.md)) `run_code_online` is refused; running without a network and reading the
files go on.

## Revocation

Where the profile `lifecycle` runs on the same host as `mcp-sandbox`, `start` mounts the
signed revocation list into it, and the server refuses every call without a current list
(`GET /health` reports it). In a distributed installation that runs `lifecycle` on another
node, the server cannot read the list: `start` and `papaia-ctl doctor lifecycle` warn, and a
deactivated person keeps the sandbox until their token expires.

## Distributed installations

`mcp-sandbox` and its executors run on the controller; they talk over a Unix socket on a
volume and cannot be split.

## When it fails

- `PK-UPSTREAM-001`: no executor took the job or it ended during the run.
  `docker compose logs papaia-sandbox-executor` says why; an executor refuses to start
  outside its own container, as root, with a capability or with a network interface.
- A run ends with the status `memory` or `timeout`: the code needs more than the limits, or
  never ends.
- The server is not offered in the workplace: the profile is off, the pairing is missing
  (`papaia-ctl pairing list`), the administrator has not approved it, or the conversation
  holds data above the class of the server.

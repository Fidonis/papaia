# papAIa

> Self-hosted, OIDC-first AI & document platform — Lean Core, built to extend.
> Developed and maintained by **Fidonis GmbH** · <https://www.fidonis.de>

papAIa is a Docker Compose platform that bundles a chat UI, an LLM proxy, local model
hosting, and a Keycloak-based SSO layer into a self-sufficient **Lean Core**. Additional
services — document management, workflow automation — attach through a standardised
**add-on contract** rather than being hard-wired into the stack.

It is built by [Fidonis GmbH](https://www.fidonis.de) on one premise: AI is only useful to
a mid-sized company if the company keeps control of its own data. Everything here runs on
the customer's own infrastructure, every model call leaves through a single auditable
gateway, and no component depends on a vendor that could withdraw it. Local, modular,
vendor-independent — that is what the architecture optimises for, and why the trade-offs
throughout this document fall the way they do.

This is the **1.16.1** release: the Lean Core is stable,
`papaia-ctl` is the single idempotent orchestrator for the full deployment lifecycle, and the
add-on infrastructure is in place for first-party and custom service modules.

**Contents** — [Services](#services) · [Quick start](#quick-start) ·
[papaia-ctl reference](#papaia-ctl-reference) · [papaia-manager](#papaia-manager) ·
[Architecture](#architecture-overview) · [Advanced configuration](#advanced-configuration)

---

## Services

Every service belongs to a Docker Compose **profile**. Nothing starts unless its profile is
listed in `COMPOSE_PROFILES`. The default set of a new installation is
`keycloak,nginx,oauth2-proxy,librechat,agentgateway`.

### Core

| Service | Profile | Port | Purpose |
|---|---|---|---|
| Keycloak | `keycloak` | 8110 | Identity & access management, OIDC issuer. Serves **HTTPS** directly. |
| Nginx Proxy Manager | `nginx` | 80 / 443 | Bundled edge reverse proxy and TLS termination |
| NPM admin UI | `nginx` | 8100 | Admin interface, guarded by an oauth2-proxy sidecar |
| oauth2-proxy | `oauth2-proxy` | 4180 | Forward-auth gateway for services without native OIDC |
| LiteLLM | `litellm` | 8200 | LLM gateway with an admin UI (generic OIDC, administrators only). Stays on where an installation from before agentgateway was not moved, or was moved on one host and not switched off; a new installation leaves it off ([which gateway serves](docs/model-gateway.md#which-gateway-serves-the-consumers)). |

Internal support containers (no published ports): `keycloak-postgres`, `litellm-db`,
`litellm-prometheus`.

### Optional

| Module | Profile | Port | Purpose |
|---|---|---|---|
| LibreChat | `librechat` | 8000 | Multi-provider chat UI, native OIDC with PKCE, with its internal stores (`librechat-mongodb`, `librechat-meilisearch`, `librechat-vectordb` (pgvector), `librechat-ragapi`) and the [chat relay](docs/chat-relay.md). On by default, for a fresh install and after an upgrade. `--no-librechat` switches it off (web search stays for the workplace); the next `start` removes its containers and its proxy host, its data and settings stay, its client is disabled and signs nobody in, and allowed tool servers outside the suite wait until it is on again. Add-ons that dock onto the chat stay compatible (add-on contract generation 21). |
| LocalAI | `localai` | 8080 | Local model inference, chat-completions API. Native OIDC, gated by the `localai-access` realm role. |
| papaia-manager | `manager` | 8120 | Browser control plane for the add-on lifecycle, the service overview, host health, model usage, backup/restore with scheduled backups, the nodes of a distributed installation, with the `rag` profile the RAG system's connections, collections and ingest jobs, and with the `knowledge-map` profile the AI map. Native OIDC. Linux hosts and Docker Desktop on macOS — see [papaia-manager](#papaia-manager). |
| Web search | `web-search` | — | SearXNG (metasearch) and Firecrawl (crawler), for the chat (with the Firecrawl MCP bridge and the Jina reranker, profile `librechat-websearch`) and for persons of the workplace (`mcp-websearch`, profile `web-search-mcp`). All internal-only. See [docs/web-search.md](docs/web-search.md). |
| RAG system | `rag` | 6333 / 8300 | Qdrant vector database, an OIDC + RBAC MCP server for LibreChat, and a scheduled document ingester, managed in papaia-manager. Not LibreChat's built-in file search — see [RAG system](#rag-system). |
| Mail relay | `smtp` | — | One internal SMTP relay that forwards to your mail server, so Keycloak can send password-reset mails and add-ons can attach it. No published port — see [Outbound mail](#outbound-mail). |
| agentgateway | `agentgateway` | 8201 | The model gateway of a new installation: [agentgateway](https://agentgateway.dev) with the platform's class guard (`model-guard`), its own metrics and, with `memory`, the processor of the memory. An installation from before moves at its upgrade from 1.16 when LiteLLM holds nothing of its own, or is switched (`setup --model-gateway=agentgateway`); a distributed installation [runs one of the two](docs/distributed.md#the-model-gateway). Its read-only administration UI signs in at Keycloak for the role `agentgateway-admin`; while it serves, the same address takes model calls with a key under `/v1` — see [docs/model-gateway.md](docs/model-gateway.md#which-gateway-serves-the-consumers). |
| Voice | `voice` | — | Local speech-to-text (Whisper) and text-to-speech (Chatterbox) behind LiteLLM, for dictation and reading aloud in the workplace and LibreChat's speech panel. All internal-only — see [Voice](#voice-local-speech). |
| People lookup | `people` | — | Exact-match lookup of persons with an assistant role for the assistant's gate, and the members (`sub` only, at most 50) of a share group for Studio's notices: whole name, mail or group id only, role filter, rate limit, audit. No published port — see [docs/people.md](docs/people.md). |
| Knowledge map | `knowledge-map` | — | An OIDC-secured MCP directory of the installation's knowledge sources: tells the chat where knowledge lives, trimmed to the caller's roles. papaia-knowledge-map 0.4.0: persons only, tokens of the audience `mcp-knowledge-map` from the chat or a client of its azp allow list (`security/knowledge-map/`), connected servers from the platform catalog; needs an https issuer. Listed in the platform catalog while on; the workplace reaches it once an administrator confirms its pairing ([in the workplace](docs/knowledge-map.md#in-the-workplace)). Internal-only — see [docs/knowledge-map.md](docs/knowledge-map.md). |
| Mein Bereich | `me` | — | The page where every person sees and changes their own settings of the installation's modules (`me-web`), and the preference store the modules read: notification channel, language, appearance, time zone (`prefs`, `prefs-db`). One pinned image, no host port; browsers reach it as `me.<domain>` through the proxy. A mandatory component, always on — see [Mein Bereich](#mein-bereich-me). |
| Workplace | `work` | — | The workplace papaia-work: conversations with the model, analyses, mail and the tools of the installed modules in one place (`work-web`, `papaia-work-bff`, `work-db`). Two pinned images, no host port; browsers reach it as `work.<domain>` through the proxy. A mandatory component, always on — see [Workplace](#workplace-work). |
| Connection registry | `connect` | — | One store for the saved credentials of mail, calendar and database accounts: a person adds an account once, a module receives it sealed for one call, every use is audited. Mutual TLS, two database logins, keys in their own volume. Reachable by Me and the add-ons that attach it only — see [Connection registry](#connection-registry-connect). |
| Memory | `memory` | — | What the models know in every conversation: rules and facts of the company, of teams (groups of the identity provider) and of each person (`papaia-memory`, `papaia-memory-db`). The model gateway adds the entries a route may carry by its data class; persons see, change and delete theirs in Mein Bereich, editors keep the shared ones in the manager. No published port — see [docs/memory.md](docs/memory.md). |
| Code sandbox | `sandbox` | — | Code for calculations and data analyses of the workplace in containers without network, secrets or privileges (`mcp-sandbox`, `papaia-sandbox-executor`); off until switched on ([docs/sandbox.md](docs/sandbox.md)) |

`librechat`, `localai`, `manager`, `web-search`, `rag`, `smtp`, `voice`, `knowledge-map`, `connect`, `memory` and `sandbox` are toggled by `papaia-ctl setup`
(`--librechat`, `--local-ai`, `--manager`, `--web-search`, `--rag`, `--smtp`, `--voice`, `--knowledge-map`, `--connect`, `--memory`, `--sandbox`). When LocalAI is enabled, setup also asks
which accelerator image to install — see [GPU acceleration](#gpu-acceleration-for-localai).
The `rag` profile is switched on by adding it to `COMPOSE_PROFILES`. Mein Bereich (`me`) and the
workplace (`work`) are mandatory components that every `setup` switches on; the connection
registry (`--connect`) is off for a fresh install. How to address them, how to switch the
registry, and what an upgrade and a backup do with them: [Mein Bereich](#mein-bereich-me),
[Workplace](#workplace-work) and [Connection registry](#connection-registry-connect).

> Everything else — document management, workflow automation — ships as an
> [add-on](#add-ons), not as a profile in this repository.

> **Tip:** behind the bundled proxy only the edge publishes ports (see
> [Published ports](#published-ports)); the ports in the table and the `*_EXT_PORT` variables
> in `src/.env.example` apply with direct port access only.

**Authentication coverage**

| Service | Approach | Notes |
|---|---|---|
| LibreChat | Native OIDC | `openid-client`, PKCE enforced; login requires `librechat-user`, `librechat-admin` grants LibreChat's ADMIN role |
| LiteLLM (UI) | Generic OIDC | API key for programmatic access; `litellm-admin` grants Admin UI access |
| agentgateway (UI) | OIDC | Read-only; only holders of the `agentgateway-admin` realm role. API keys for `/v1`. Models are changed in papaia-manager with the role `agentgateway-editor`, which `papaia-admin` does not include |
| LocalAI | Native OIDC | Only users holding the `localai-access` realm role can sign in |
| papaia-manager | Native OIDC | `MANAGER_ADMIN_ROLE` grants full access, `MANAGER_USER_ROLE` the dashboard only, `MANAGER_IDENTITY_ADMIN_ROLE` the Users page |
| qdrant-mcp, qdrant-ingest (MCP) | OIDC bearer token | Validate the user token LibreChat forwards; audiences `mcp-qdrant` and `mcp-qdrant-ingest`; qdrant-ingest also requires the `qdrant-ingest-operator` realm role |
| NPM admin UI | oauth2-proxy sidecar | Restricted to `npm-admin` via `--allowed-group` |
| oauth2-proxy | Forward-auth gateway | Guards services without native OIDC |

Per-service admin roles (`librechat-admin`, `litellm-admin`, `manager-admin`,
`npm-admin`, ...) compose under one umbrella role, `papaia-admin` — grant that
for "admin everywhere", or grant a single per-service role for narrower
access. The admin roles of add-ons (`espocrm-admin`, `paperless-admin`, ...) join
`papaia-admin` the same way; one taken out of `papaia-admin` by hand in Keycloak stays
out. See `src/infra/keycloak/README.md` for the full role table.

---

## Quick start

### Prerequisites

- Docker and Docker Compose 2.20.0 or newer (the Compose files use `include:` and
  `depends_on.required`; [`doctor`](#doctor) checks it)
- Python 3.12+ with the `venv` module (Debian/Ubuntu: `sudo apt-get install -y python3
  python3-venv`; Debian 13, Ubuntu 24.04 and newer ship 3.12 or later). Nothing else is
  installed into it by hand: `papaia-ctl setup` builds its own runtime environment in
  `tools/.runtime/` from `tools/runtime.lock` (PyYAML, the platform kit and the kit's
  dependencies, every package pinned by hash) and runs every command from it. `setup`
  picks the first `python3` of 3.12 or newer on `PATH`; `PAPAIA_PYTHON=/absolute/path`
  names another one. That interpreter, its standard library and, for a shared or framework
  build, its `libpython` or framework binary must be owned by root or by the owner of
  `tools/` and writable by neither the group nor everyone (a system or package-manager
  Python is); the environment runs on them. `papaia-ctl` checks these files, not their
  parent directories or other shared libraries; keep the base in root-owned directories.
- Access to the Python package index while the environment is built, or a mirror
  (`PIP_INDEX_URL`) or a directory of the wheels (`PIP_FIND_LINKS`); `pip` reads either
  from the environment, from `PIP_CONFIG_FILE` or from `/etc/pip.conf`. Only the index,
  mirror, proxy and certificate settings are supported there; an option that moves the
  install elsewhere fails the build. Hashes are checked in every case, so a mirror cannot
  hand over other packages.
- `openssl`, only when Keycloak TLS is enabled
- A host of one of the [size profiles](#size-profiles), at least `small-no-model` (8 cores,
  32 GB, 200 GB free; [`doctor`](#doctor) checks it)
- Linux, macOS, or WSL2

`setup`, `upgrade` and `rollback` build the runtime environment, or reuse it. On a
checkout that has none yet, `hostnames`, `doctor` and `restore` build it the same way: they
are the commands run before `setup` on a fresh installation and without one after the loss
of the host. Every other command only uses the environment: it runs
`tools/.runtime/current/bin/python` by its absolute path, with the caller's working
directory off its module path, and stops with one line naming `papaia-ctl setup` when the
environment is missing, built for another `runtime.lock`, or writable by the group or by
everyone. So after `setup`,
`sudo tools/papaia-ctl ...` needs nothing on root's `PATH` (sudo's `secure_path` does not
matter), and a second account, for example the one that approves pairings, needs only read
access to the checkout. `doctor ctl_runtime` reports the environment.

The management panel runs `papaia-ctl` in its own container against the mounted checkout,
where the host's interpreter, on which the environment is built, does not exist. In a
container `setup`, `upgrade` and `rollback` therefore build an environment of their own in
`tools/.runtime-container/`, and `tools/.runtime` stays as the host built it. The other
commands use the container's environment there; without one that fits the checkout,
`lib.cli` runs on the container's Python (`PAPAIA_PYTHON` or the first one on `PATH` at 3.12
or newer), which has to import the kit and PyYAML and pass the same ownership and write-bit
checks as the environment.

After an upgrade in the panel the host may have no environment for the new release yet. The
next `papaia-ctl` command on the host, whichever it is, then builds it as `setup` does, with
the first Python of 3.12 or newer on `PATH` or `PAPAIA_PYTHON`, and goes on. It does so in
two cases only: the environment is intact but was built on an interpreter this machine does
not have (releases up to 1.15.0 put the panel's environment in the place of the host's), or a
container moved the checkout to a release with another `runtime.lock`. An environment that is
writable by others, owned by another account or changed is refused as before. The build needs
the package index or a wheel directory (above) and write access to `tools/`; without either
the command stops and names the one to run, `papaia-ctl doctor ctl_runtime`.

**On 1.15.0 or older:** the host refuses every command that does not build the environment
(`restore`, `status`, `doctor`, `backup`) after an upgrade in the panel that failed or was
rolled back. Run `papaia-ctl setup -y` once on the host, then the command. After a
`git checkout` back to such a release, before the `restore` that puts its configuration back,
run `papaia-ctl setup --help` instead: it builds the environment and changes nothing else.
Before that `git checkout`, stop the stack with `papaia-ctl stop --clean-up --addons`: the older
release does not know every service and add-on of the newer one and can leave networks of them,
over which its start may refuse with `PAPAIA_SUBNET_POOL`.

#### macOS

papAIa runs on Docker Desktop for Mac, on Apple Silicon and Intel. What differs from a
Linux host:

- **Docker Desktop memory.** The containers run in Docker Desktop's VM, so the 8 GB
  recommendation applies to the memory assigned to it (Settings > Resources). `doctor`
  measures what Docker reports.
- **Python.** The `python3` of the Xcode Command Line Tools is 3.9, too old for
  `papaia-ctl`. Install a current one with `brew install python`; `setup` finds Homebrew's
  `python3.X` even when the older `python3` comes first on `PATH`, and builds its runtime
  environment with it. No package is installed by hand.
- **Bash and OpenSSL.** The system Bash 3.2 and the system LibreSSL work; Homebrew's
  versions are not needed.
- **Paths.** Docker Desktop bind-mounts only the host paths it shares with its VM
  (Settings > Resources > File sharing; `/Users`, `/Volumes`, `/private`, `/tmp` and
  `/var/folders` by default). Keep the checkout, `--config-dir` and `--backup-dir` there:
  LibreChat mounts files from `src/ai/librechat/` in the checkout, as well as
  `LIBRECHAT_AGENTS_DIR` and `LIBRECHAT_PROMPTS_DIR` when they are set. A checkout under
  `/Users` with the default config directory next to it works. `/opt` works only after it
  is added under File sharing, and `/srv` cannot be created on the read-only system volume.
- **LocalAI on the Apple GPU.** In Docker Desktop's VM LocalAI runs on the CPU. On an
  Apple Silicon Mac with Docker Desktop, `setup` offers to run it natively on the GPU
  instead; see [Native LocalAI on Apple Silicon](#native-localai-on-apple-silicon).
- **papaia-manager.** It runs on Docker Desktop, with its workspace, configuration and
  backup directories below `/Users`; a checkout there with the default directories meets
  this. `setup` recognises Docker Desktop and defaults to *yes* there; with another
  engine it defaults to *no*, so leave the profile off (`--no-manager`). See
  [papaia-manager](#papaia-manager).
- **Keycloak certificate.** With the default local URLs, browsers on the Mac check
  Keycloak's certificate against the login keychain. `setup` offers to trust the
  generated local CA there once, for TLS server certificates only (no admin rights
  needed; macOS may still ask for the login password, and over SSH the step fails and
  `setup` prints the command). In a non-interactive run, or when the offer is declined,
  it prints the command instead:

  ```bash
  security add-trusted-cert -r trustRoot -p ssl \
    -k ~/Library/Keychains/login.keychain-db "$PAPAIA_CONFIG_DIR/certs/local-ca.crt"
  ```

  A local CA that `setup` creates can only sign for Keycloak's names (`keycloak`,
  `localhost`, `host.docker.internal`), and its key `keys/local-ca.key` is readable by
  its owner only. A CA from an earlier release keeps working without that limit. To
  replace it:

  1. Delete `$PAPAIA_CONFIG_DIR/certs/local-ca.crt`, `certs/keycloak.crt` and
     `$PAPAIA_CONFIG_DIR/keys/` and run `setup` again.
  2. Restart the stack with `papaia-ctl stop` and `papaia-ctl start`, so that Keycloak
     and the containers that read `local-ca.crt` pick up the new files.
  3. Remove the trust of the old CA from the login keychain. Both CAs are named
     `papaia-local-ca`, and a trust added by an earlier release covers every policy, not
     only TLS. List the certificates with that name and their SHA-1 hashes, then delete the
     old one by its hash (the new one's hash is shown by
     `openssl x509 -noout -fingerprint -sha1 -in "$PAPAIA_CONFIG_DIR/certs/local-ca.crt"`):

     ```bash
     security find-certificate -a -c papaia-local-ca -Z ~/Library/Keychains/login.keychain-db
     security delete-certificate -t -Z <SHA-1 of the old CA> ~/Library/Keychains/login.keychain-db
     ```

  4. Trust the new CA with the `security add-trusted-cert` command above.

  An add-on that issues certificates with this CA for names other than these three is
  affected by the limit as well (see Fidonis/papaia-addons#71).

  The browsers reach Keycloak at `host.docker.internal`, which resolves on the Mac only
  through an `/etc/hosts` entry; `setup` prints the command when it is missing.

  The server certificate is issued for 825 days with `serverAuth`, as macOS requires.
  `setup` renews an older or expiring one with the same CA, so the trust stays; restart
  the stack afterwards (`papaia-ctl stop`, `papaia-ctl start`).
- **Edge CA.** Behind the bundled proxy with `tls: internal`, the host names
  (`https://auth.<env>.papaia.localhost:<edge port>`, ...) are served with certificates of
  the installation's edge CA (see [Host names and add-on interfaces](#host-names-and-add-on-interfaces)).
  `setup` offers to trust it in the login keychain the same way, for TLS server
  certificates only, or prints the command:

  ```bash
  security add-trusted-cert -r trustRoot -p ssl \
    -k ~/Library/Keychains/login.keychain-db "$PAPAIA_CONFIG_DIR/certs/edge-ca.crt"
  ```

  The edge CA can only sign for the installation's two local domains
  (`<env>.papaia.localhost`, `<env>.papaia-apps.localhost`).
- **Web search on Apple Silicon.** The Firecrawl MCP image exists for `linux/amd64` only and
  runs emulated; Docker Desktop provides the emulation (Rosetta or QEMU).
- **LocalAI.** Docker on macOS has no GPU access, so LocalAI runs on the CPU. `setup`
  detects this and picks the `cpu` variant.

### Fresh installation: seven commands plus one per module

The whole installation of a server; the core takes seven commands, and each module chosen in
row 6 of the question round takes one `addon install` more:

```bash
git clone --branch v1.16.1 https://github.com/Fidonis/papaia.git papaia   # 1
cd papaia && tools/papaia-ctl hostnames                                    # 2  DNS names to create
tools/papaia-ctl doctor                                                    # 3  host check (size profile)
tools/papaia-ctl setup                                                     # 4  question round
tools/papaia-ctl addon install <module> --path=<module directory>          # 5  once per chosen module
tools/papaia-ctl start                                                     # 6  core and every installed module
tools/papaia-ctl doctor                                                    # 7  final check, exit code 0
tools/papaia-ctl backup                                                    # 8  first restore point
```

At its end, command 4 shows the exchange-right pairings of the signed bill of materials with
the sha256 of the list and asks to confirm it (`setup -y` confirms only with
`--approve-pairings=<sha256>`; `-y` alone confirms nothing). Confirming it confirms the read
pairings and, while `approvals.four_eyes` is `off` (the default), also approves the write
pairings by the same host account, audited as `selbstfreigabe`, so Mein Bereich and the
workplace can store language and appearance right after `start`, whatever data class the
audience serves. With `approvals.four_eyes on` (always in security profile `kritis`) every
write pairing waits, and `setup` and `pairing confirm` print the exact `papaia-ctl pairing
approve` command the second person runs for each of them
([ADR 0042](docs/adr/0042-let-the-requester-approve-a-write-pairing-where-four-eyes-is-off.md), [ADR 0047](docs/adr/0047-let-approvals-four-eyes-decide-every-host-approval.md)).

Row 6 of the question round checks the module list against this release's offer and records
it in `setup-answers.yaml`; it installs nothing yet. Each chosen module is installed with
command 5, from the directory its README names (see [`addon`](#addon)), so a server with
all five modules takes 7 + 5 = **12 commands**, one with no module 7. `start` without a
switch then brings up the core and every installed module.

Command 2 builds the runtime environment of `papaia-ctl` (see
[Prerequisites](#prerequisites)), so it needs the package index or the mirror; commands 3
and 4 reuse it. Between commands 1 and 2, [check the download](#check-the-download) inside
`papaia/` and return with `cd ..`. Before command 4: install Docker, create the DNS entries
`hostnames` lists, mount the backup target, with internal TLS plan to distribute the root
certificate of the platform CA, and decide the
[address range of the networks](#address-range-before-the-first-setup).
With a SQL Server source for Data, building the SQL Server driver layer is one command more,
documented by the Data module; accepting the vendor's licence there is one more input
(typically 14, at most 16).

**On Linux, with an operator who is not root**, one step needs root. Some services run as a
user of their own and read keys that only root can hand to them, so `start` stops before it
starts anything and prints the command to run once:

```bash
sudo tools/papaia-ctl pki renew   # hands certificates and audit client folders to the services
tools/papaia-ctl start
```

The rest of the configuration directory stays with the operator. Renewing a certificate
that was handed over needs root too, so run the renewal of [docs/pki.md](docs/pki.md) as
root.

### Check the download

The release tags are not signed, and a release on GitHub carries no checksum or signature
file. What a checkout does carry is the signed bill of materials of its release,
`compat/suite-<VERSION>.yaml`: it names the commit of this repository the release was built
from and the digest of every image. Check it in the checkout before the first `papaia-ctl`
command, with `openssl` and `git` alone. This needs a fresh `git clone`: a source archive has
no history to compare against, and 3 does not list files added beside the tracked ones.

```bash
V="$(cat VERSION)"
sig="$(mktemp)"

# 1  signature of the bill of materials: prints "Verified OK"
openssl base64 -d -A -in "compat/suite-$V.yaml.sig" -out "$sig"
openssl dgst -sha256 -verify compat/release-key.pub -signature "$sig" "compat/suite-$V.yaml"

# 2  sha256 fingerprint of the key that signed it
openssl pkey -pubin -in compat/release-key.pub -outform DER | openssl dgst -sha256

# 3  the files against the commit the bill of materials names: prints nothing
commit="$(grep -A4 '^  - name: "papaia"$' "compat/suite-$V.yaml" | sed -n 's/^ *commit: "\(.*\)"$/\1/p')"
git diff --name-only "$commit" -- ':!*.md' ':!compat/suite-*'
```

Do not install from a checkout where 1 does not print `Verified OK`, or where 3 lists a file
or fails. 3 leaves out the Markdown files and the bills of materials, which a release may
change after that commit.

1 and 3 show that the checkout agrees with itself, not who published it: the key arrives with
the same download as the file it signed. For that, compare the fingerprint of 2 with one you
have from elsewhere, for example from an installation you already run, and do not take it
from the release page of the same release. This repository names no second place to get it
from, so a first installation rests on the HTTPS connection to GitHub.

The images need no step of their own: before any container of the installation starts,
`start` checks each image it is about to run against this bill of materials, digest and
signature ([Image pinning and signatures](#image-pinning-and-signatures)). Outside that check
are the helper container of `backup` and `restore`, whose image is pinned by its digest in
`tools/`, and what an explicit switch lets through: `--insecure-images` skips the check for
that command, and `--accept-unlisted-images` accepts the images of an add-on that is not part
of the release by their digest, without a signature.

### Address range before the first `setup`

Every network of the installation takes an address range. Without a setting it comes from
Docker's default address pools, which all Compose projects of the host share and which hold
about thirty networks. The core alone takes 12 to 16, depending on the modules, the RAG system
four or five more, and each add-on further ones. Once the pools are used up, `start`,
`addon start` or `addon upgrade` cannot create a network, and Docker answers with one of
these, depending on its release:

```text
all predefined address pools have been fully subnetted
could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network
```

With more than a few modules, or where Docker's default ranges overlap the company network,
give the installation a range of its own already with the first `setup`, in place of
command 4. The switch counts as one more input of the question round.

```bash
tools/papaia-ctl setup --subnet-pool=10.240.0.0/16
```

Take a private range that nothing else in the network uses. Changing it later means removing
the containers and networks once; [Address range of the
networks](docs/network.md#address-range-of-the-networks) has the rules and the steps.

### Question round

On a fresh installation `setup` asks the rows of this table, at most fifteen inputs, and
nothing else. Instead of answering on the terminal, give an answer file:
`setup --answers=FILE` reads the same answers and counts the same inputs.

| # | Key | Input | Asked | Example |
|---|---|---|---|---|
| 1 | `domain` | Base domain | always | `example.org` |
| 2 | `apps_domain` | Domain for Studio apps | only with Studio; empty: apps under apps.<base domain> | `example-apps.org` |
| 3 | `tls` | TLS certificate | always | `internal` |
| 4 | `upstream_idp` | Upstream identity provider | always | `/root/papaia-answers/idp.yaml` |
| 5 | `admin_mail` | Mail address of the first administrator | always | `it@example.org` |
| 6 | `modules` | Modules | always | `studio,data,flow,assist,paperless` |
| 7 | `size_profile` | Size profile | always | `small` |
| 8 | `model_source` | Model source | only with a size profile without a local model (small-no-model, large) | `https://models.example.org/v1` |
| 9 | `mail` | Mail answer file | always | `/root/papaia-answers/smtp.env` |
| 10 | `memory` | Memory of the models | always | `manual` |
| 11 | `backup_target` | Backup target | always | `/mnt/papaia-backup` |
| 12 | `backup_key` | Backup key | always | `generate` |
| 13 | `registry` | Registry | only from the answer file, for images not pulled publicly | `registry.example.com/papaia/` |
| 14 | `approve_pairings` | Summary and read pairings | after setup writes the configuration; never by -y | - |
| 15 | `backup_key_check` | Last eight characters of the backup key | after setup, only with backup key generate | - |

**How inputs are counted.** One question is one input. A compound answer (a URL, a
certificate bundle, an answer file) counts once: its format is shown here with an example,
`setup` checks it at once and, when it does not pass, asks only that question again. Every
switch on the command line of `setup` counts as one input too, so the seven commands use none.
A typical installation (all modules, internal TLS, no upstream provider, profile `small`,
public images, generated backup keys) takes rows 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14 and 15:
**13 inputs**; without Studio 12; the largest case (`small-no-model`, a private registry, an
upstream provider) 15. `setup` prints the count at the end.

What is not asked is derived: every public URL from the base domain (`auth.<domain>`,
`chat.<domain>`, ...) behind the bundled proxy, the sender `papaia@<domain>` when the mail
answer file names none, the contact point users see (`Verwaltung von <domain>` with the mail
address of row 5; `doctor contact_point` warns until you set your own with
[`settings`](#settings)). The size of the host is measured against the chosen profile before
anything is written (see [Size profiles](#size-profiles)); a host below it stops `setup` with
the size that is missing.

The answer file (format `papaia.setup-answers/1`; unknown keys are refused):

```yaml
format: papaia.setup-answers/1
domain: example.org
apps_domain: example-apps.org     # only with studio; empty: apps under apps.example.org
tls: internal                     # see row 3 below: the edge CA, or a bundle (checked, not yet served)
upstream_idp: ""                  # or /root/papaia-answers/idp.yaml, see docs/federation.md
admin_mail: it@example.org
modules: studio,data,flow,assist,paperless
size_profile: small
# model_source: https://models.example.org/v1   (only with small-no-model or large)
mail: /root/papaia-answers/smtp.env              # or none
memory: manual                    # none, manual or learning; see row 10 below
backup_target: /mnt/papaia-backup
backup_key: betrieb:age1...,notfall:age1...      # or generate (on a terminal only)
# registry: registry.example.com/papaia/         (only for images not pulled publicly)
# approve_pairings: sha256:<the digest setup shows>
```

The mail answer file `smtp.env` (mode `0600`, owned by you) names the mail server and its
password; the password goes straight to the relay's secret store:

```ini
SMTP_URL=smtp+starttls://relay-user@mail.example.org:587
SMTP_PASSWORD=<password of relay-user>
# SMTP_FROM=papaia@example.org
```

`smtps://` is TLS from the first byte (port 465), `smtp://` is no encryption and no login.
`setup` checks the file at once: its mode (a file others can read is refused, `chmod 600`),
its form, and then the mail server it names (greeting, STARTTLS or TLS and the login; no
mail is sent). A file or a server that does not pass asks only this question again; a mail
server not reachable yet is answered `none` and switched on later with `setup --smtp`. The
password is never shown or logged and the file is never copied: `setup` keeps only its path
in `setup-answers.yaml`. At the end `setup` asks you to delete the file (`rm
/root/papaia-answers/smtp.env`); `doctor mail_answer_file` warns while it still exists. To
change the password later, use `setup --smtp` (see [Outbound mail](#outbound-mail)).
Without a terminal (`setup --answers=FILE -y`) every answer that does not pass is named and
nothing is written; `generate` for the backup key needs a terminal, since the private keys
are shown once there. The pairings of row 14 are never confirmed by `-y`: on a terminal
`setup` asks, otherwise give `approve_pairings` (or `--approve-pairings=`) with the digest
setup printed. Rows 14 and 15 come after the configuration is written, as part of the same
`setup`.

Row 3 takes `internal` or the absolute path of a PEM bundle with the certificate chain and
its key (mode `0600`). With `internal`, the installation's edge CA issues a certificate for
every host name the bundled proxy serves, and `start` sets it on the proxy hosts; the one
step left to you is to distribute its root certificate `$PAPAIA_CONFIG_DIR/certs/edge-ca.crt`
to the browsers and hosts that reach the installation (see
[Host names and add-on interfaces](#host-names-and-add-on-interfaces)). `setup` checks a
bundle at once (names, key, mode) and records it, but the bundled proxy does not serve it
yet: until it does, answer `internal`, or add the bundle as the custom certificate of the
proxy hosts in Nginx Proxy Manager yourself.

Row 10 switches the [memory](docs/memory.md) on: `none` (also an empty answer or a file without
the key) leaves it off, `manual` is for entries that people and editors write themselves, with `learning` a model
also reads what people write in the chat and suggests entries, which each person confirms for
herself. Settle the works council and data protection before `learning`
([what to settle](docs/memory.md#before-you-switch-learning-on)); the manager or `papaia-ctl
settings set memory.learning on` switches it on later.

Without a second domain (row 2 empty) the apps live under `apps.<base domain>` of the
platform's own site (`INGRESS_APP_SINGLE_SITE=true`), and Studio shows a lasting warning:
cookies of the platform domain then reach the apps' host. A certificate bundle of row 3 must
then cover `*.apps.<base domain>` as well.

### Size profiles

| Profile | CPU | Memory | Free disk | Model |
|---|---|---|---|---|
| `small-no-model` | 8 cores | 32 GB | 200 GB | your own model server (row 8, recorded only) |
| `small` | 8 cores | 64 GB, or 32 GB and a GPU with 16 GB video memory | 300 GB | the default model in LocalAI on this host |
| `large` | 16 cores | 64 GB | 500 GB | your own model server (row 8, recorded only) |

Row 8 is asked for both profiles without a local model. Its URL is checked and recorded in
`setup-answers.yaml`, but the model gateway does not use it as its upstream yet: after `setup`,
declare your model server in the
[model file](docs/model-gateway.md#models-and-keys-of-your-own) (on LiteLLM also possible in
its admin UI). The embedding model of the `rag`
profile is the exception: it has to be a route of the gateway configuration
([docs/rag.md](docs/rag.md#model-keys)).

`doctor` measures the host in its check `profile_size`: before `setup` against the smallest
profile, afterwards against the one in `PAPAIA_SIZE_PROFILE`. CPU and memory are what Docker
sees (on Docker Desktop the VM), the disk is the free space of Docker's data root (or of the
configuration directory where the host cannot see it). Memory tolerates five per cent less
than the profile, the kernel's share of a host sold with that much.

### Single-host setup

**1. Clone the repository**

```bash
git clone --branch v1.16.1 https://github.com/Fidonis/papaia.git
cd papaia
```

Install a release tag, not `main`: the bill of materials of a release names the images of
that release, and `main` may already pin newer ones, which `start` then refuses. Then
[check the download](#check-the-download).

Keep the directory name `papaia`: `setup` derives `PAPAIA_WORKSPACE_DIR` (the directory that
contains the checkout) and the default backup target from it only under that name, and the
[papaia-manager](#host-requirements) finds the checkout through it.

**2. Run setup**

```bash
tools/papaia-ctl setup
```

On a fresh installation, `setup` on a terminal asks the [question round](#question-round).
Decide the [address range of the networks](#address-range-before-the-first-setup) before this
first run.
On an existing installation, with no flags, `setup` walks through the values it cannot derive
on its own — the public URL
of the server (`PAPAIA_HOST`), the public Keycloak URL (`AUTH_HOST`), whether to enable web
search (and an optional reranker model), whether to enable local AI (and its public URL), and
whether to install the [RAG system](#rag-system) (and the public URL of Qdrant), and whether
to send mail through the [mail relay](#outbound-mail) (and the mail server behind it). Each
prompt is pre-filled with a sensible default; the RAG question defaults to *yes* on a new
installation, the mail question to *no*. Everything else — secrets, OIDC endpoints,
TLS certificates, rendered configs — is generated automatically.

For unattended / CI use:

```bash
tools/papaia-ctl setup --non-interactive \
  --app-host=https://papaia.example.com \
  --auth-host=https://auth.papaia.example.com
```

> In non-interactive mode, `--local-ai` and `--web-search` are **not** implied. Without those
> flags the corresponding profiles stay as they are — off, on a fresh install. The same holds
> for `--localai-variant`: omitted, the current image variant is kept. Pass
> `--localai-variant=auto` to let the host detection decide.

**3. Start the stack**

```bash
tools/papaia-ctl start
```

This copies the generated `.env` files into the checkout, re-renders the configuration, and
runs `docker compose up -d` for the core and every active add-on. Keycloak imports the
`papaia` realm automatically on first start.

Start a subset of profiles for this run only:

```bash
tools/papaia-ctl start --profiles=keycloak,librechat,litellm
```

**4. Sign in**

Once the stack is up, a local install behind the bundled proxy (the default) serves its
interfaces on host names below `localhost` (see
[Host names and add-on interfaces](#host-names-and-add-on-interfaces)); for the default
project `papaia` and the edge port 443:

- LibreChat — `https://chat.papaia.localhost`
- Keycloak — `https://auth.papaia.localhost`; the edge answers its admin console under
  `/admin/` with 403. Accounts and roles are managed on papaia-manager's *Users* page; for
  the console itself open a short window with
  [`papaia-ctl keycloak-console open`](#keycloak-admin-console-window) (user `admin`, setup
  generates the password; read it with
  `grep '^KC_ADMIN_PASSWORD=' "$PAPAIA_CONFIG_DIR/infra/keycloak/.env" | cut -d= -f2-`)
- papaia-manager — `https://manager.papaia.localhost`, when the `manager` profile is active
  (Linux hosts and Docker Desktop on macOS — see [papaia-manager](#papaia-manager))

With direct ports (`no_proxy` or `--allow-direct-port-access`) and the app host
`http://host.docker.internal` they are `http://localhost:8000`,
`https://host.docker.internal:8110` and `http://localhost:8120`.

The realm ships one account, `admin` (roles `papaia-admin`, `user`, `localai-access` and the
default role every new account gets), and no test user. Its first password is generated by
setup and must be changed at the first sign-in; read it with
`grep '^KC_REALM_ADMIN_PASSWORD=' "$PAPAIA_CONFIG_DIR/infra/keycloak/.env" | cut -d= -f2-`.
In both commands `$PAPAIA_CONFIG_DIR` stands for the configuration directory,
`../papaia-config` beside the checkout unless `setup` was given `--config-dir`;
`papaia-ctl` does not set the variable in your shell.
On an installation from an earlier release, the next `start` gives the old `admin` /
`admin` account this password the same way and disables `testuser` / `testuser` while
their passwords were never changed.

### Stopping

```bash
tools/papaia-ctl stop              # pause containers, keep them (volumes untouched)
tools/papaia-ctl stop --clean-up   # remove containers and networks, keep volumes
```

---

## papaia-ctl reference

`papaia-ctl` (`tools/papaia-ctl`) is the single orchestrator for the papAIa deployment
lifecycle: bootstrapping, configuration rendering, and stack management. The Bash dispatcher
handles CLI parsing, interactive prompts, and `docker compose` calls; all `.env` / YAML /
JSON manipulation is delegated to `tools/lib/*.py`.

All operations are **idempotent by default** — re-running any command leaves already-set
values unchanged.

```
papaia-ctl setup     [OPTIONS]
papaia-ctl start     [--addons] [--profiles=LIST] [--config-dir=PATH]
papaia-ctl stop      [--clean-up [--volumes]] [--addons] [--profiles=LIST] [--config-dir=PATH]
papaia-ctl upgrade   [--version=X.Y.Z] [--dry-run [--json]] [--force] [-y] [--identity=FILE|-]
                     [--no-rollback-key] [--stage=NAME[,NAME]] [--addon-path=NAME=DIR]
                     [--config-dir=PATH]
papaia-ctl upgrade   --resume [--identity=FILE|-] [--stage=NAME[,NAME]] | --release-lock [-y]
                     | --finalize [-y]
papaia-ctl rollback  [--restore-point=R0] [--identity=FILE|-] [--accept-data-loss] [-y]
papaia-ctl uninstall [--clean-up] [--addons] [-y] [--config-dir=PATH]
papaia-ctl backup    [--backup-dir=PATH] [--retention-period-days=N]
                     [--only=SELECTOR[,SELECTOR]] [--exclude-volume=NAME[,NAME]]
                     [--config-dir=PATH]
papaia-ctl backup-delete --restore-point=ID [--restore-point=ID ...] [--backup-dir=PATH]
                     [-y] [--config-dir=PATH]
papaia-ctl restore   [--from=PATH] [--restore-point=ID|latest] [--list]
                     [--only=SELECTOR[,SELECTOR]] [--restart-clean] [--no-restart]
                     [--insecure-images] [-y] [--config-dir=PATH]
papaia-ctl post-restore [--since=EPOCH] [--config-dir=PATH]
papaia-ctl recover-snapshot [--insecure-images] [--config-dir=PATH]
papaia-ctl backup mirror [--erasure-mirror=PATH|none] [--offsite-retention=DAYS]
papaia-ctl halt set  [--reason=TEXT] [--config-dir=PATH]
papaia-ctl halt clear --reason=TEXT [--config-dir=PATH]
papaia-ctl halt status [--json] [--config-dir=PATH]
papaia-ctl checks run [--json] [--no-mail] [--all] [--config-dir=PATH]
papaia-ctl checks list [--json] [--config-dir=PATH]
papaia-ctl checks timer enable|disable|status [--config-dir=PATH]
papaia-ctl delegations lifetime [--idle-days=N] [--max-days=N] [--json] [--config-dir=PATH]
papaia-ctl npm-provision [--config-dir=PATH]
papaia-ctl keycloak-role-sync [--config-dir=PATH]
papaia-ctl realm sync [--check] [--config-dir=PATH]
papaia-ctl realm keys apply <module> [--config-dir=PATH]
papaia-ctl pairing   <list [--json]|confirm --approve-pairings=SHA256> [--config-dir=PATH]
papaia-ctl pairing   <approve|revoke> --client=NAME --audience=NAME [--effects=rwdx]
                     [--config-dir=PATH]
papaia-ctl report    permissions --by=person|system [--format=json|csv] --token-file=PATH|-
                     [--config-dir=PATH]   (docs/permission-report.md)
papaia-ctl report    confirm --key=KEY --digest=SHA256 --token-file=PATH|- [--config-dir=PATH]
papaia-ctl breakglass <create --address=EMAIL|rotate|status> [--config-dir=PATH]
                     [--test-password-file=FILE]   (create, rotate; pre-release cores only)
papaia-ctl startgate open --unverified --reason=TEXT --requested-by=SUB --confirmed-by=SUB
                     [--config-dir=PATH]   (docs/lifecycle.md#core-start-gate)
papaia-ctl startgate acknowledge --reason=TEXT --by=SUB [--config-dir=PATH]
papaia-ctl keycloak-console open --minutes=N --reason=TEXT [--requested-by=SUB]
                     [--config-dir=PATH]   (#keycloak-admin-console-window)
papaia-ctl keycloak-console close|status [--config-dir=PATH]
papaia-ctl service-account list [--json] [--config-dir=PATH]
papaia-ctl service-account rotate <id> [--grace=SECONDS] [--config-dir=PATH]
papaia-ctl status    [--json] [--profiles=LIST] [--addons] [--config-dir=PATH]
papaia-ctl doctor    [--json] [--skip=CHECK[,CHECK]] [--config-dir=PATH]
papaia-ctl addon     <install|start|stop|remove|uninstall> <name> [OPTIONS]
papaia-ctl addon     check [--target-core=PATH] [--json] [--force] [--config-dir=PATH]
papaia-ctl addon     upgrade <name> --path=DIR [--dry-run [--json]] [--no-backup] [--no-restart]
                     [--answers-file=FILE] [--force] [--insecure-images] [-y] [--config-dir=PATH]
papaia-ctl addon     rollback <name> [--restore-data [--identity=FILE|-]] [--no-restart] [--force]
                     [--insecure-images] [-y] [--config-dir=PATH]
papaia-ctl addon     list [--json] [--config-dir=PATH]
papaia-ctl librechat clear-history <email> [--before=YYYY-MM-DD] [--dry-run] [-y]
                     [--config-dir=PATH]
papaia-ctl work      clear-history <email> [--before=YYYY-MM-DD] [--dry-run] [-y]
                     [--config-dir=PATH]
papaia-ctl topology  <show [--json]|validate|firewall [--format=table|json|csv]>
                     [--config-dir=PATH]
papaia-ctl node      <add|list|check|remove|join-bundle|renew-link|sync> [OPTIONS]
papaia-ctl help
```

All flags use the `--flag=VALUE` form. `papaia-ctl` is **flag-driven, not environment-driven**:
exporting `PAPAIA_CONFIG_DIR` in your shell has no effect on the CLI — pass `--config-dir`
instead.

### `setup`

Full bootstrap: prompts for public URLs, generates secrets, derives OIDC endpoints, renders
the complete configuration, and writes `deployment.yaml`. Turns a fresh checkout into a
runnable stack.

```bash
tools/papaia-ctl setup [OPTIONS]
```

| Flag | Default | Purpose |
|---|---|---|
| `--config-dir=PATH` | `../papaia-config` | Config directory location |
| `--env=NAME` | `papaia` | Sets `COMPOSE_PROJECT_NAME` / `DOCKER_NETWORK` to `papaia-<NAME>` / `papaia-<NAME>-net` |
| `--host-ip=IP` | `0.0.0.0` | Bind address for published ports |
| `--app-host=URL` | _(prompted)_ | Public papAIa URL — scheme + host + optional port, no trailing path |
| `--auth-host=URL` | _(derived)_ | Public Keycloak URL; only relevant with `internal_keycloak` |
| `--librechat-host=URL` | _(derived)_ | Public LibreChat URL if it differs from `--app-host`; asked only while the chat is on |
| `--litellm-host=URL` | _(derived)_ | Public LiteLLM URL if it differs from `--app-host` |
| `--localai-host=URL` | _(derived)_ | Public LocalAI URL if it differs from `--app-host` |
| `--manager-host=URL` | _(derived)_ | Public papaia-manager URL if it differs from `--app-host` |
| `--qdrant-host=URL` | _(derived)_ | Public Qdrant URL; derived as `qdrant.<domain>` on the edge, `<app-host>:6333` with direct port access |
| `--npm-admin-host=URL` | _(derived)_ | Public URL of the Nginx PM admin UI |
| `--auth-provider=VALUE` | `internal_keycloak` | `internal_keycloak` or `external_oidc` |
| `--oidc-issuer=URL` | _(required for `external_oidc`)_ | External OIDC issuer URL |
| `--reverse-proxy-provider=VALUE` | _(auto-detected)_ | `internal_nginx`, `external_proxy`, or `no_proxy` |
| `--external-reverse-proxy` | _(auto from URL scheme)_ | Legacy alias for `--reverse-proxy-provider=external_proxy` |
| `--no-external-reverse-proxy` | — | Legacy alias for `--reverse-proxy-provider=internal_nginx` |
| `--allow-direct-port-access` | — | Skip the reverse proxy entirely; the core services publish ports directly through a generated override (expert, development only) |
| `--librechat` / `--no-librechat` | _(prompted, default on)_ | Toggle the `librechat` profile: the chat, its stores and the [chat relay](docs/chat-relay.md). Web search stays for the workplace. The chat's data and settings are kept; `stop --clean-up --volumes --profiles=librechat` deletes the data |
| `--web-search` / `--no-web-search` | _(prompted, default on)_ | Toggle the `web-search` profile: web search for the chat and for persons of the workplace ([docs/web-search.md](docs/web-search.md)) |
| `--reranker-model=NAME` | _(prompted, optional)_ | LiteLLM model name used for reranking |
| `--backup-dir=PATH` | `$PAPAIA_WORKSPACE_DIR/backup` | Default target of `papaia-ctl backup`; stored as `PAPAIA_BACKUP_DIR`. A later `setup` without the flag keeps the stored value, whatever path it names |
| `--subnet-pool=CIDR` | _(Docker's default pools)_ | Private IPv4 range every network of the installation takes its range from, stored as `PAPAIA_SUBNET_POOL` ([Address range of the networks](docs/network.md#address-range-of-the-networks)). Refused when it overlaps a Docker network of another stack |
| `--subnet-block=N` / `--no-subnet-pool` | `24` | Prefix length of one block of the pool (24 to 28); `--no-subnet-pool` returns to Docker's default pools |
| `--local-ai` / `--no-local-ai` | _(prompted, default on)_ | Toggle the `localai` profile |
| `--localai-variant=NAME` | _(prompted, auto-detected)_ | LocalAI accelerator image: `cpu`, `nvidia-cuda-12`, `nvidia-cuda-13`, `intel`, `hipblas`, `vulkan`, or `auto` |
| `--localai-runtime=container\|native` | _(prompted on an Apple Silicon Mac with Docker Desktop, default `native` there; `container` elsewhere)_ | Where LocalAI runs: in its container, or as a process on the Apple GPU ([Native LocalAI on Apple Silicon](#native-localai-on-apple-silicon)). `native` is refused with exit 2 on any other host (and while Docker Desktop is not running); `container` is accepted everywhere |
| `--manager` / `--no-manager` | _(prompted, default on; on macOS off unless Docker Desktop)_ | Toggle the `manager` profile |
| `--rag` / `--no-rag` | _(prompted, default on)_ | Toggle the `rag` profile. `--rag` is refused while the `qdrant`, `qdrant-connect` or `qdrant-ingest` add-on is active |
| `--rag-docling` / `--no-rag-docling` | _(off; not prompted)_ | Toggle the `rag-docling` profile: docling-serve as a second text extractor beside Tika, on the internal extraction network, and `QI_DOCLING_URL` in `ai/rag/.env`. Needs `rag` and goes with it. The pinned ingester 1.5.0 uses it for jobs with `extraction.engine: docling` ([docs/rag.md](docs/rag.md#layout-extraction-with-docling)) |
| `--voice` / `--no-voice` | _(prompted, default off)_ | Toggle the `voice` profile (the local [speech engines](#voice-local-speech)) |
| `--voice-variant=cpu\|nvidia\|hipblas\|auto` | _(prompted while voice is on)_ | Which image the TTS engine runs on; `auto` probes the host like the LocalAI image choice |
| `--knowledge-map` / `--no-knowledge-map` | _(prompted, default off)_ | Toggle the `knowledge-map` profile (the [knowledge map](docs/knowledge-map.md)); switching it on also generates its secrets on an installation set up before the module existed |
| `--me` / `--no-me` | _(always on)_ | The `me` profile ([Mein Bereich](#mein-bereich-me), [ADR 0020](docs/adr/0020-mein-bereich-and-the-preference-store-as-core-profile.md)) is a mandatory component: every setup switches it on, also on an installation set up without it. `--me` changes nothing; `--no-me` is refused and nothing is written |
| `--me-account-url=URL` | _(kept; empty)_ | Account page of the sign-in service that Mein Bereich links (`ME_ACCOUNT_URL`), a plain https link. Empty: `<issuer>/account`, the account console of a Keycloak realm. With an external identity provider whose issuer is no Keycloak realm, setup warns until one is set |
| `--connect` / `--no-connect` | _(prompted, default off)_ | Toggle the `connect` profile (the connection registry, [ADR 0021](docs/adr/0021-connection-registry-as-a-core-profile.md)); its two database passwords are generated once |
| `--memory` / `--no-memory` | _(keeps the choice, default off)_ | Toggle the `memory` profile ([docs/memory.md](docs/memory.md), [ADR 0052](docs/adr/0052-keep-the-memory-of-persons-and-the-company-in-a-core-service.md)); its database passwords and keys are generated once. LibreChat's own memory is off while the profile is on |
| `--sandbox` / `--no-sandbox` | _(keeps the choice, default off)_ | Toggle the `sandbox` profile (code execution for the workplace, [docs/sandbox.md](docs/sandbox.md), [ADR 0061](docs/adr/0061-run-model-written-code-in-a-sandbox-without-privileges.md)) |
| `--smtp` / `--no-smtp` | _(prompted, default off)_ | Toggle the `smtp` profile (the [mail relay](#outbound-mail)). `--no-smtp` keeps the stored settings |
| `--smtp-host=HOST` | _(prompted)_ | Mail server the relay forwards to: host name or IPv4 address, no scheme and no port |
| `--smtp-security=MODE` | `starttls` | `starttls`, `tls` (implicit TLS) or `none` (no encryption and no login) |
| `--smtp-port=PORT` | by mode: 587, 465, 25 | Port of the mail server |
| `--smtp-user=NAME` / `--smtp-no-auth` | _(prompted)_ | Login of the mail server, or none. The password is read from the environment variable `PAPAIA_SMTP_PASSWORD`, never from an argument |
| `--smtp-from=ADDRESS` | _(prompted)_ | Address the mails are sent from |
| `--smtp-from-name=NAME` | the installation name | Accepted only when it repeats the name of the installation (`name` in `overlay/platform/branding.yaml`, `papAIa` without it): every mail is sent under that name |
| `--force` | — | Regenerate all secrets unconditionally |
| `--answers=FILE` | — | A fresh installation from an answer file instead of the questions (see [Question round](#question-round)); refused for an existing installation |
| `-y` / `--non-interactive` | — | Skip all prompts; supply required values as flags. Never confirms pairings |
| `--approve-pairings=SHA256` | _(prompted)_ | Confirm the pairings of the signed bill of materials whose list has this sha256 (as `setup` and `papaia-ctl pairing list` show it); the one way to confirm them without the question |
| `--env-only` | — | Re-write the `.env` files only; skip reconfiguration |
| `--topology=single\|distributed` | `single` (prompted for a new installation) | One machine, or several machines (see [Distributed installations](#distributed-installations)) |
| `--node=NAME=ADDR[,ssh=USER@HOST[:PORT]][,root=DIR][,gpu=HINT][,npm_admin_host=URL]` | — | A machine of a distributed installation, repeatable. A node without `ssh=` is the controller: the machine `setup` runs on. `npm_admin_host` is the admin URL of a second proxy on that node |
| `--controller=NAME` | _(the node without `ssh=`)_ | Which node is the controller |
| `--preset=dmz-split\|dmz-edge` | — | Placement for two nodes: `dmz-split` puts Nginx Proxy Manager, Keycloak, the mail relay and LiteLLM on the other node, `dmz-edge` only Nginx Proxy Manager and LiteLLM |
| `--place=SERVICE=NODE` | — | Place one service, repeatable (overrides the preset). Services: `nginx`, `keycloak`, `litellm`, `agentgateway`, `librechat`, `websearch`, `localai`, `rag`, `smtp`, `manager`. `nginx` alone takes several nodes (`--place=nginx=edge,internal`, the first the default proxy; see [docs/distributed.md](docs/distributed.md#several-proxies)) |
| `--link-port=PORT` | `7443` | The port the nodes connect to each other on |
| `--topology-file=PATH` | — | The `topology` block from a file instead of the flags above; keeps the choice reviewable |

Omitting a toggle flag in non-interactive mode is **sticky**: the current profile set is left
untouched rather than reset to a default.

**What `setup` does automatically**

- **Secret generation** — fills every `GENERATE_*` placeholder in the shipped `.env.example`
  files. Only values that literally start with `GENERATE_` are treated as secrets. Most get
  24 bytes of hex; `*_COOKIE_SECRET` gets 32 raw bytes base64url; LibreChat's `CREDS_KEY` /
  `CREDS_IV` get their exact required lengths.
- **Sticky reuse** — an already-set secret is never rotated on re-run. `--force` regenerates
  every one of them unconditionally.
- **Secret aliasing** — canonical secrets (for example `KC_LIBRECHAT_CLIENT_SECRET`) are
  fanned out to every service that must hold the same value. No manual copy-paste between
  `.env` files.
- **Hostname derivation** — the OIDC issuer, its split endpoints (auth / token / JWKS), and
  the per-service public URLs are derived from `--app-host` / `--auth-host`.
- **Reverse-proxy detection** — an HTTPS `--app-host` implies an external TLS terminator, so
  the bundled Nginx Proxy Manager is omitted. Override with `--reverse-proxy-provider`.
- **Keycloak TLS** — generates a local self-signed CA and a Keycloak server certificate.
- **Realm secret baking** — writes secrets directly into `papaia-realm.json` before the realm
  file reaches Keycloak, rather than relying on Keycloak's `${env.*}` substitution at import.
- **Configuration render** — see [Configuration & render lifecycle](#configuration--render-lifecycle).
- **`deployment.yaml`** — writes the resolved profiles, platform version, and add-on list.
- **Pairings** — when the signed bill of materials of the checkout lists exchange-right
  pairings (which module client may exchange a person's token for which audience),
  `setup` shows each one with client, audience, effects and whether it reads or writes,
  and the sha256 of the list, and asks once. Yes (or `--approve-pairings=<sha256>`)
  confirms the read pairings; every pairing that writes or deletes waits for a second
  person (`papaia-ctl pairing approve`, run by another host account) and is assigned to
  no client until then. `-y` never confirms: `setup -y` completes, assigns nothing of the
  list and prints the command to confirm it later. Each decision is an audit row with
  the host account and the time. See "Pairing approval" in
  [`docs/architecture.md`](docs/architecture.md).
- **Modules offered** — `setup` then names the modules this release offers (Studio, Data,
  Flow, Assistant, Paperless). Paperless is offered only when the signed bill of materials of the checkout lists
  its gate (an image with `component: paperless-gate`); without it, or in a checkout
  without a bill of materials, `setup` says that Paperless is not offered and why. A bill
  of materials that does not verify stops `setup`.

**Distributed setup.** A distributed installation is set up once, as a new installation.
`setup` asks for it interactively ("on this machine" or "on several machines": names and
addresses of the two machines, a preset or a node per service, the link port), or takes
`--topology=distributed` with `--node` and `--preset`/`--place`, or a `--topology-file`. It
validates the placement before anything is written, renders one bundle per node, prints the
topology and the firewall rules to open, and writes a join archive for every node that is not
enrolled yet (see [`node`](#node)). Once every node is enrolled it runs a preflight (SSH,
Docker, Compose, clock) and offers to start the installation.

`setup --topology=distributed` on a config directory that already holds an installation exits
with 2 and changes nothing: an existing installation keeps its shape, and a repeated `setup`
asks nothing new. To move an installation onto several machines, set the distributed one up
in a new config directory and bring the data over with `backup` and `restore`.

```bash
tools/papaia-ctl setup -y --app-host=https://papaia.example.org \
  --auth-host=https://auth.example.org --librechat-host=https://chat.example.org \
  --litellm-host=https://llm.example.org \
  --topology=distributed --node=internal=10.0.2.10 \
  --node=edge=10.0.1.10,ssh=papaia@10.0.1.10 --preset=dmz-split
```

### `hostnames`

```bash
tools/papaia-ctl hostnames [--config-dir=PATH]
```

The DNS names to create, all pointing at this host. Before `setup` it needs no configuration
and prints them as patterns (`<base domain>`, `*.<base domain>`, the app domain); afterwards
it prints the names of this installation: every interface of the core and the active add-ons
behind the proxy, and the app domain with its subdomains when Studio is chosen. It changes
nothing.

### `start`

```bash
tools/papaia-ctl start [--addons|--no-addons] [--profiles=LIST] [--insecure-images] [--config-dir=PATH]
```

Without a switch `start` brings up the core and every active add-on (the modules chosen in
the question round or installed since). `--no-addons` starts the core only; with
`--profiles` the add-ons start only when `--addons` is given as well.

A start without `--profiles` runs exactly the profiles that are on: before `up`, it removes
the containers of a core service whose profiles are all off (after `setup --no-librechat`,
the chat, its stores and the relay, and the chat's part of the web search) and names them. Their volumes stay,
so the data is there when the profile is switched on again. `npm-provision` removes the
proxy host of such an interface, and the realm sync disables the chat's client while the
chat is off, which ends its open sessions. `status` and `doctor` name a container that runs
although its profile is off. A start with `--profiles` leaves the other profiles as they are. In a
distributed installation a start without `--profiles` does the same on every node it starts,
which also removes the containers of a service that now runs on another node.

Adds any variable the checkout's `.env.example` files ship and the config directory's
`.env` lacks (existing values are never changed), copies the `.env` files from the config
directory into the checkout, re-renders the configuration, then runs `docker compose up -d`.

Because rendering happens on **every** `start`, new templates, new add-on fragments and
edits under `overlay/` are rendered into the configuration directory automatically. A
container that is already running keeps the file it was created with (most targets are
bind-mounted single files, and a render replaces the file), so an edit takes effect once the
service is recreated. `start` does that itself for LiteLLM (see
[LocalAI models in LiteLLM](#localai-models-in-litellm)); for another service run
`papaia-ctl stop --clean-up --profiles=<profile>` followed by `start`.
To move the installation to a newer
release, use [`upgrade`](#upgrade) rather than `git pull` — it also runs the migrations
the release ships with.

The active add-ons start **before** the core, so that the add-on
networks exist by the time the core's generated override files are applied. An override whose
network does not exist yet is skipped rather than failing the start.

**Exit status.** `start` ends with 0 when everything came up. A step after `up` that fails
(the realm sync, the model keys, the chat role of papaia-replay) makes it end with 3 after
the other steps ran. When the core runs and the only failure is an add-on that did not
start, it ends with 4: the add-ons are named on stderr with the command that starts each
one (`papaia-ctl addon start <name>`), the core and the other add-ons run. A script that
treats every non-zero status as a failed start keeps working; [`upgrade`](#upgrade) takes 4
as a warning and goes on.

`start` runs the compatibility check of [`addon check`](#addon) against all active add-ons
before bringing up the core, with or without `--addons`. If any add-on is INCOMPATIBLE the
start is aborted: an add-on the core no longer supports, or one whose required add-ons
(`requires.addons`) are not active or no longer in range. Pass `--force`, or set warn mode
(`PAPAIA_COMPAT_MODE=warn` or `mode: dev` in `deployment.yaml`), to demote incompatibility to
a warning and proceed.

Before the first container starts, `start` checks every image it is about to run against the
signed suite bill of materials of the checkout: see [Image pinning and
signatures](#image-pinning-and-signatures). An image that is not listed with its digest, or
not signed, aborts the start; nothing is started.

`--profiles` takes a comma-separated list of Compose profiles and overrides `COMPOSE_PROFILES`
for this invocation only. The selection is validated up front: a profile list that names no
service, or that cuts off a service from a dependency it hard-requires, is rejected with exit
code 2 instead of being handed to Compose.

In a distributed installation `start` renders the node bundles, hands every node its release
and its bundle, and starts in order: the link gateways, then Keycloak and the mail relay, then
LiteLLM, then LibreChat, web search, the RAG system, LocalAI and papaia-manager, and the Nginx
Proxy Manager last, so nothing is reachable half-started. Every service starts on the node it
is placed on. The provisioning steps run on the node of their service. `--node=NAME` starts
one node only. A node that fails stops the sequence with a message that names it; whatever
already runs keeps running, and running `start` again is safe.

### `stop`

```bash
tools/papaia-ctl stop [--clean-up [--volumes]] [--addons] [--profiles=LIST] [--config-dir=PATH]
```

Without `--clean-up`: `docker compose stop` — containers are paused but not removed; volumes
and networks are kept. With `--clean-up`: `docker compose down` — containers are removed,
volumes are kept. `--addons` applies the same operation to all active add-ons; with
`--clean-up` it takes them down once more after the core, which removes the add-on networks
the core was attached to (a network a core service outside `--profiles` still uses stays).

`--profiles` restricts the operation to the services of those profiles and is validated the
same way as on [`start`](#start) — without that gate an unresolvable profile list would make
Compose fall back to stopping every container of the project.

In a distributed installation `stop` runs the start order backwards (the proxy first, the
link gateways last). `--node=NAME` stops one node; `--volumes` is not available there.

`--volumes` (only together with `--clean-up` and `--profiles`) also deletes the data of those
profiles: `docker compose down --volumes` removes the named volumes of their services and the
anonymous volumes of their containers (a Redis or Postgres image declares one). It is limited to
the optional modules (`librechat`, `litellm`, `localai`, `web-search`, `rag`, `smtp`, `voice`, `knowledge-map`, `connect`, and the profiles that follow from web search, `web-search-mcp` and `librechat-websearch`); the always-on services, the
mandatory component Mein Bereich (`me`) and the manager keep their data, and any other profile is refused before anything runs.
A volume a restore created without the labels of Compose goes as well. One that stays, because a
container still uses it or because it belongs to another Compose project, is named with its
reason, and the command exits 3: its data is still there.

With a [native LocalAI](#native-localai-on-apple-silicon), `stop` also unloads and disables its
launchd job first (unless `--profiles` leaves `localai` out), and `--volumes` with the `localai`
profile also deletes its `models/` and `backends/` directories.

papaia-manager's Settings > Modules tab switches the optional modules on and off with these
pieces and offers to delete a module's data and settings when it switches one off. It uses two
internal commands of the core's Python entry point (`python3 -m lib.cli --repo-root R
--config-dir C ...`): `module-info --module=NAME` prints the named volumes the module owns, whether
they exist, whether it is a mandatory component (`mandatory`: Mein Bereich, whose data and
settings `module-purge` refuses to delete), what its settings consist of and the questions `setup` asks when the module is
switched on (the public URL of LocalAI and of Qdrant: the `setup` option that takes the answer,
the default derived from the stack's host and whether the question is still open), as JSON, and
writes nothing; `module-purge
--module=NAME [--data] [--config] [--operator-files]` removes the module's named volumes (by name, from the compose
files' own table of who mounts what; for a native LocalAI its `models/` and `backends/`
directories instead, listed under `directories` by `module-info`) and/or puts its settings back
to what the release ships (its
`.env` files and the public URL kept in the root `.env`, plus the files it keeps outside them:
the mail relay's password, the RAG catalog, the rendered knowledge map, the module list of Mein
Bereich and the file of its database password). `--operator-files`
deletes what the operator wrote by hand for the module (the knowledge map's declarations,
overrides, governance records and gold set, listed under `operator_files` by `module-info`)
and the rendered map built from them; neither `--data` nor `--config` touches these files. A question is open when its stored URL is empty, a
placeholder or the one the release ships, which is what the reset leaves, so a front end can ask it
again before it switches the module on. A later `setup` run derives the URL from the stack's host
again and closes the question.
Both refuse a module that is still switched on, and `--config` for the RAG system only together
with `--data`: the ingester's stored credentials are encrypted with a secret that
`--config` regenerates, so the settings cannot be reset with the data kept. The documents folder
of the RAG system is never deleted. Generated secrets are regenerated only where no other module
holds a copy; for the others the module's generated values stay as they are.

### `upgrade`

```bash
tools/papaia-ctl upgrade [--version=X.Y.Z] [--dry-run [--json]] [--force] [-y] \
  [--insecure-images] [--external-proxy-checked] [--exclude-volume=NAME[,NAME]] \
  [--identity=FILE|-] [--no-rollback-key] [--stage=NAME[,NAME]] \
  [--addon-path=NAME=DIR ...] [--answers=FILE] [--accept-unlisted-images=ADDON ...] \
  [--approve-pairings=SHA256] [--config-dir=PATH]
tools/papaia-ctl upgrade --resume [--identity=FILE|-] [--stage=NAME[,NAME]] [-y] \
  [--accept-unlisted-images=ADDON ...] [--approve-pairings=SHA256]
tools/papaia-ctl upgrade --verify-changes
tools/papaia-ctl upgrade --release-lock [-y]
tools/papaia-ctl upgrade --finalize [-y]
tools/papaia-ctl rollback [--restore-point=R0] [--identity=FILE|-] [--accept-data-loss] [-y]
```

Moves the installation to a release. Without `--version` the newest release is used;
when the installation already runs it, the command reports so and exits 0, which makes
it safe to run unattended. `--version` accepts `1.9.0` and `v1.9.0` alike and is the
only way onto a pre-release. Downgrades are refused — restore a backup instead.

The run, in order:

1. Refuses to start unless the checkout is a git clone without uncommitted changes to
   tracked files. Everything `papaia-ctl` writes into the checkout is gitignored, so a
   healthy installation passes. A clone that belongs to another account than the one
   running `papaia-ctl` (root on an operator's clone, or the management panel) is still
   used when it and its `.git` belong to root or to the owner of `tools/`; when git
   cannot use a `.git` all the same, the refusal names git's own reason.
2. Fetches the release tags and resolves the target version. The fetch never asks a
   question: `git` prompts for nothing, and SSH runs in batch mode unless you set a command of
   your own (`GIT_SSH_COMMAND`, `GIT_SSH` or `core.sshCommand`), which finds no terminal to
   ask at either. It ends after 60 seconds. When it fails, a warning names what `git` said
   and the upgrade goes on with the tags the checkout has; with `--version` and a tag that is
   already there, that warning is all it takes.
3. Checks all active add-ons against the target release — the same evaluation as
   `addon check --target-core=PATH`, run against a temporary worktree of the target
   tag. An incompatible add-on aborts the upgrade before anything is touched, and so
   does an add-on whose required add-ons (`requires.addons`) are not active or not in
   range; `--force` demotes it to a warning.
   Then every image of the target release is checked against the target's signed
   bill of materials, and that bill against the release key of the installed checkout
   (digest and signature, see [Image pinning and
   signatures](#image-pinning-and-signatures)); a mismatch aborts before anything is
   changed. `--force` does not lift this; only `--insecure-images` does, for every image of
   the run. An active add-on that the target's delivery does not include (the target's bill
   of materials lists none of its image repositories) can be accepted for this upgrade
   alone with `--accept-unlisted-images=ADDON`, once per add-on (see *Add-ons outside the
   target's delivery* below).
   Then stage 0 walks through the change manifests of the core and of the add-ons the run
   moves, and every answer is given before anything is changed (see *Change manifests*
   below).
   Then stage 0 makes the rollback key of this upgrade (see *Rollback key* below); with
   `--no-rollback-key` the backup key of the operator is checked instead, and without a
   matching key nothing is started.
4. Creates restore point R0 (`backup`, encrypted to the backup recipients and to the
   rollback key), switches
   the write lock on and stops the stack. A restore point is mandatory; `--no-backup`
   is refused. R0 has to be complete: when an archive could not be written (the backup
   target full, a volume that cannot be read), the upgrade stops there, names what R0 lacks
   and the cause, and changes nothing: the stack keeps running, and `-y` does not lift the
   stop. A volume that fills itself again, such as the model cache `papaia_localai-models`,
   can be left out on purpose with `--exclude-volume=NAME[,NAME]` (also known from `backup`):
   R0 then does not hold it, a `rollback` deletes the volume with `--restart-clean`, and the
   service downloads it again; `rollback` names such volumes before it asks. A name that is
   not a volume of the installation is refused. The incomplete point stays at the target;
   `backup-delete` removes it. This stop and the option belong to the first phase, so they
   act in upgrades that start from 1.12.0 or later (see [First upgrade into the staged
   release](#upgrade)).
5. Checks out the release tag and re-executes itself from the new tree, so the
   migrations, the render logic and the setup pass of the target release are the ones
   that run.
6. Runs the pending migration scripts (see below), re-renders the configuration
   through the sticky setup pass — every answered question is kept — and starts the
   stack again. A start that ends with status 4 (the core runs, only add-ons did not
   start, see [`start`](#start)) does not stop the upgrade: it names the add-ons, notes
   that they stay down, and the stages go on (see *Add-ons that do not start* below).
7. Runs the module stages and ends the write lock.

`--dry-run` stops after step 3 and prints the current version, the target version, the
migrations that would run and every stage with what it does to each module. It needs no
key. `-y` skips the confirmation prompt; without a TTY it is required.

**Stages.** The upgrade runs in stages, in this order:

| Stage | What happens |
|---|---|
| 0 `preflight` | add-on check against the target and its suite matrix, image check, backup key check; then, all at once and before anything is backed up or stopped, what stage 1 and the render of stage 2 would refuse: a backup recipient, a confirmed backup target and room for twice the last restore point (not on a retry that keeps R0), and a dry render of the target's configuration with the overlays as they are (a refusal is only a warning while migrations are due), and an `external_proxy` installation that crosses the 1.10 removal of the core ports (a proxy that forwards to them would answer 502 for every core host; `--external-proxy-checked` acknowledges it, see [External reverse proxy](#external-reverse-proxy)) |
| 1 `restore-point` | restore point R0; from here on the write lock is on |
| 2 `core` | core and manager: tag change, migrations, render, start |
| 3 `me` | nothing for the core profile `me`: its image is pinned in the core's compose file and changes with the core in stage 2. Only an installation that still runs Me as an add-on gets an `addon upgrade` here, from `--addon-path=papaia-me=DIR`; otherwise the plan lists the stage as `absent` |
| 4 `data`, 5 `studio`, 6 `flow`, 7 `assist` | `addon upgrade` of the module from the checkout given with `--addon-path=NAME=DIR` |
| 8 `finish` | write lock off; the duration of each stage is printed |

`--stage=core` runs stages 0 to 2 only; after stage 2 the module stages may run one at a
time and in any order with `upgrade --resume --stage=NAME`, as long as a module that
another one requires (`requires.addons`) comes first. Without `--stage` every stage that
is still due runs in the order above (Data before Studio).

A module without `--addon-path` stays at its version when the target core still accepts it
(its version is in the target's suite or the one before it, `compat/suite.yaml`); the plan
then says that an update is recommended. A module the target does not accept stops the
upgrade before anything changes, naming the module and the versions the target accepts.
With `--force` the upgrade goes ahead, and that module is stopped, set inactive and marked
`blocked` in `deployment.yaml` (with the reason); its data is not touched. Install a version
the target accepts with `addon install` and start it to bring it back. A module that is not
installed is not installed by the upgrade.

**Change manifests (stage 0).** A release ships `changes/<x.y.z>.yaml` (format
`papaia.change-manifest/1`, schema `tools/schemas/change-manifest.v1.json`, ADR 0039) with
what it needs from the operator beyond its migrations; an add-on ships the same next to its
`papaia-app.yaml`, by its own version. Stage 0 collects the entries of every file with
`installed < version <= target`, for the core and for every add-on moved with
`--addon-path`, in that order and by version, so a jump over several releases shows every
entry in between. Left out are entries whose `applies_to` (profiles, add-ons, security
profile, topology, `.env` values) does not match, whose `until` the target reaches, and
those already answered in `$PAPAIA_CONFIG_DIR/changes/answers.json`.

| Kind | The operator | Answer |
|---|---|---|
| `info` | reads it | `ack` |
| `optional_feature` | opts in or not; the entry names the `.env` keys (and core profiles) a yes sets | `yes` / `no`, default `no` |
| `required_action` | nothing if its migration does it (`automatic`); otherwise follows its steps after the upgrade | none in stage 0 |
| `known_gap` | is warned; the entry names the check that finds the gap | `ack` |

- On a terminal every entry is asked, an invalid answer again. Without one the answers come
  from `--answers=FILE`. That file is a YAML mapping with `format: papaia.upgrade-answers/1`
  and keys `<component>/<entry id>`, for example `core/core.guided-upgrades: ack`. It may be
  at most 64 KiB. A key that names no entry of the manifests involved is refused. A missing
  optional feature is its default `no`. A missing `ack` stops the run unless `-y` is given.
  `-y` acknowledges `info` and `known_gap` entries but answers nothing else. The run then
  names every key that is missing or invalid, and nothing has been changed.
- `--dry-run` lists the entries with their defaults and checks, and asks nothing. Given an
  answer file, it also names what the run would stop at.
- `--dry-run --json` puts only the listing on standard output, in the format
  `papaia.change-listing/1`: per entry its key, kind, texts, default, steps and verify or
  check command, plus `would_stop`. Every other message of the dry run goes to standard
  error.
- The answers are recorded once R0 is taken: a yes is written to the component's `.env`
  (the root `.env`, or the add-on's bundle `.env`) before the render of the second phase.
  Each answer gets one `papaia.audit/1` row (event `upgrade_change`) and one record in
  `changes/answers.json`. That file is part of every restore point, so a rollback to R0
  returns to the answers of the old version, and a second run asks nothing already
  answered.
- A `required_action` is done by the upgrade or by the operator.
  - An `automatic` one is done by its migration. It counts as done once the migration is in
    `migrations/applied.json` and its verify, if any, passes.
  - A manual one is recorded as open. It is shown with its steps once the stage that
    brings the new code of its component is over: `core` for the core, the module stage of
    an add-on.
  - Before every later stage, and before `finish`, the open actions that are due run their
    verify. A verify is a `papaia-ctl` subcommand of the checkout or an action of the
    add-on, run without a shell and with a timeout; only the result is kept.
  - While one has not passed, the run stops before that stage with the write lock on
    (awaiting_action). `upgrade --resume` runs only the open verifies and then continues
    with that stage.
  - An action marked `after_lock` writes through a module, which the lock refuses. It does
    not hold the lock: `finish` ends the lock and then shows its steps. The run stays
    awaiting that action until `upgrade --resume` (or `upgrade --verify-changes`) finds its
    verify passing.
  - `upgrade --finalize` refuses while an action is open.
  - `doctor upgrade_changes` fails while an action is open, and warns for every known gap
    of the installed versions with its check.
- The same walk-through reports the drift of your overlay and override files from the
  target's standard (`drift/<file>#<path>`, `drift/archive`; see *How far your files are
  from the standard* under [Configuration & render lifecycle](#configuration--render-lifecycle)).
- Stage 0 runs the installed release's code, so the walk-through acts in upgrades started
  from 1.13.0 or newer. The first manifests are `changes/1.12.0.yaml` and
  `changes/1.13.0.yaml`.

**Add-ons outside the target's delivery.** An add-on that the installed release lists and
the target does not (a module that is not part of the target's suite) stops the upgrade at
stage 0: the target's bill of materials lists none of its image repositories, and
`addon install --accept-unlisted-images` checks against the bill of the installed release
only. `--accept-unlisted-images=ADDON` applies the rule of `addon install` to one active
add-on during the upgrade:

```bash
tools/papaia-ctl upgrade --version=1.16.1 --accept-unlisted-images=papaia-data --dry-run
tools/papaia-ctl upgrade --version=1.16.1 --accept-unlisted-images=papaia-data -y
```

- The option names one active add-on, never the core, and is repeated for another one;
  it does not go with `--insecure-images`, `--release-lock` or `--finalize`.
- It accepts exactly the digests the add-on runs now whose repositories the target's bill
  of materials does not list at all and, for an add-on the run moves with `--addon-path`,
  those of the new version as well, so that `addon rollback` still passes the image check.
  Stage 0 checks the images of such a new version with or without the option: one that
  would be refused stops the upgrade before anything is changed, instead of in the stage of
  the add-on. An image of a repository the target lists (another tag or digest, no valid
  signature) is refused as before, and the unlisted images of an add-on the option does not
  name still stop the upgrade; the refusal names the add-ons
  the option could accept. An add-on that joins the suite with the target is such a case:
  see [docs/deployment.md](docs/deployment.md#studio-flow-and-the-assistant-on-the-way-to-1160)
  for Studio, Flow and the assistant on the way to 1.16.0.
- Stage 0 shows what is accepted as `addon install` does: origin, digests, the declared
  operations with their effect and the networks the add-on asks for, of an add-on the run
  moves as its new version declares them. `--dry-run` shows the same and accepts nothing.
- A run started by an earlier release checked only what ran then. When the stage of an add-on
  refuses the new images, the message names the way on: `upgrade --resume
  --accept-unlisted-images=ADDON` hands the option to that stage's `addon upgrade`, and
  `addon rollback` keeps the version to go back to.
- The acceptance is written to `$PAPAIA_CONFIG_DIR/trust/accepted-images.json`, in addition
  to what the add-on was accepted with before, with one `papaia.audit/1` row per add-on
  (`addon_images_accepted`, `"command": "upgrade"`, the target version and the run's
  correlation id), only after stage 0 has passed and R0 is taken. A refused upgrade
  accepts nothing, and a rollback to R0 leaves no acceptance of the upgrade behind.
- For a module of the suite that no bill of materials lists (Data, and an add-on under the
  name `papaia-knowledge-map`) the option also confirms the module's files, those of
  `--addon-path` when the run moves it. Without the confirmation the upgrade stops at stage
  0 ([architecture](docs/architecture.md), "Names of the suite"). An upgrade started from
  1.15.0 does not do this yet: there you confirm after it, with `papaia-ctl addon install
  papaia-data --accept-unlisted-images` and `papaia-ctl addon start papaia-data`. Run both on
  the host: papaia-manager cannot install or upgrade Data.
- The option is never stored: the next upgrade asks again for what its target does not
  list. Stage 0 runs in the installed release, so the option works for upgrades started
  from a release that has it (1.13.0 or newer).

**New pairings (stage 0).** When the signed bill of materials of the target lists
exchange-right pairings nobody decided on yet, `upgrade` shows them after its question
whether to proceed, each with client, audience, effects and whether it reads or writes,
and the sha256 of the whole list, and asks once (default: no). A yes is written after the
checkout moved and before the stack starts, so no further `start` is needed.
`--approve-pairings=<sha256>` does the same without a terminal, also with `upgrade
--resume`; a sha256 of another list is refused before anything changes. `--dry-run` shows
the pairings and the sha256 and changes nothing. `-y` never confirms: the upgrade goes on,
and its closing report gives the number of open pairings and the `pairing confirm` command.
`approvals.four_eyes` applies as in `setup`, and each decision is an audit row. Stage 0
runs the installed release's code, so an upgrade started from a release without this asks
nothing and ends with the closing report. `doctor pairings` warns for as long as a pairing
of the installed suite is not recorded.

**Rollback key (stage 0).** Stage 0 makes a one-off age key pair for the upgrade. Restore
point R0 is encrypted to the backup recipients **and** to this key, so `papaia-ctl rollback`
can open R0 without the operator's private key, also at night with the key safe out of
reach. The private key lives on this host only, in
`$PAPAIA_CONFIG_DIR/state/rollback/<upgrade-id>.key` (folder `0700`, file `0600`); `backup`
never archives `state/`, so it never reaches the backup target. It opens R0 only, that is
data that lies on this host in clear anyway; the delegation and revocation list keys are
not in R0. Somebody with access to the backup target alone still cannot read R0.

The key is deleted by `upgrade --finalize -y` once you keep the upgrade, by `rollback` and
`upgrade --release-lock` (the run ends without the upgrade), and otherwise when its window
ends: `PAPAIA_ROLLBACK_WINDOW_HOURS` (root `.env`, default `72`, from `24` to `168`) after the
upgrade finished. `backup` (for example the scheduled one), `upgrade` and `rollback` remove a
key whose window has ended; `doctor rollback_window` shows the time left and fails for a key
still there after its window. Every key made or deleted writes one `papaia.audit/1` row
(`rollback-key`, ids and the public key only).

**Backup key (stage 0, RE-85).** Without a rollback key (`--no-rollback-key`, a distributed
installation, or when none could be made) the way back needs the backup key of a recipient
in `PAPAIA_BACKUP_RECIPIENTS`. Stage 0 then asks for it with `--identity=FILE` (or
`--identity=-` to read it from standard input) and opens a check block encrypted to those
recipients with it. If that fails, the upgrade stops with "Without a matching backup key
there is no way back; the upgrade was not started." and nothing has changed. A key given
with a rollback key in place is checked the same way. The key is only held in memory; it is
never written to disk. `upgrade --resume` needs it only for a run without a rollback key.
A run an earlier release began and this one took over has no rollback key either; when its
R0 was written unencrypted (by a release before sealed backups), R0 opens without a key and
a retry or `--resume` asks for none.

**Version after a failed render.** `platform_version` in `deployment.yaml` is stamped only
after the target's configuration was rendered. A render the target refuses (for example an
overlay setting it no longer accepts) leaves the previous version, so
`papaia-ctl upgrade --version=<target>` continues the kept run once the cause is fixed.

**Write lock.** From restore point R0 until the finish stage, `$PAPAIA_CONFIG_DIR/state/
write-lock.json` (`papaia.write-lock/1`) is present. It sits next to the halt file in the
folder every service mounts read-only (see [docs/halt.md](docs/halt.md)); a service that
finds it active accepts reads only and answers every write with "The installation is being
updated. Your change was not saved. Please try again once the update has finished." A lock
file that cannot be read counts as active. When a stage fails, the lock stays, so going
back to R0 loses no data. The failure output names the way back:
`stop --clean-up --addons`, because the previous release does not know every service and add-on
of this one, `git checkout` of the previous tag, `setup --help`, which only builds the runtime
environment of that release, `restore --restore-point=R0`, then
`upgrade --release-lock -y`, which ends the lock only when both the checkout and the
configuration are back at the release the upgrade started from. The same in one command is
`papaia-ctl rollback -y` (see [`rollback`](#rollback)). A retried
`upgrade --version=X.Y.Z` to the same target keeps R0; `upgrade --resume` continues the
module stages. The state of the run is in `$PAPAIA_CONFIG_DIR/state/upgrade.json`; every
change of state (begin, each stage, a blocked module, finish, lock released) writes one
`papaia.audit/1` row with the run's correlation id.

**Continuing a failed core stage.** When stage 2 fails after the checkout moved (a
migration, the render or the start), the failure report names `papaia-ctl upgrade --resume`.
It runs stage 2 again from the target's checkout: the migrations the ledger records are
skipped (with migrations still pending, the stack is stopped first, in case it was started
since), the configuration is applied again and the stack starts, then the module stages and
the finish stage follow, which end the write lock. `papaia-ctl upgrade --version=X.Y.Z`
(the same target) does the same when the target's configuration is stamped already and
the command would otherwise report "Already at X.Y.Z". `--resume` takes `--identity=FILE`
for a run without a rollback key and `--insecure-images` as the upgrade itself does.

**Add-ons that do not start.** The final start of stage 2 can end with status 4: the core
runs and only add-ons did not start. A module that may hold erased records does not start
while a step is due in `$PAPAIA_CONFIG_DIR/module-actions.pending` (left by
`recover-snapshot`, `restore` and `rollback`) and the step fails, for example because the
add-on's version does not know the trigger. The upgrade then goes on: it names the add-ons,
records stage 2 as done, runs the module stages and the finish stage and ends the write lock.
The add-on stays down and its step stays due; start it with `papaia-ctl addon start <name>`
once the cause is fixed, or upgrade it to a version that starts. Every other failure of the
start (status 3) keeps the write lock on, as above. Stage 0 names every add-on with a step
due before anything is stopped (a warning, not a refusal), so it can be settled first with
`papaia-ctl addon start <name>`, or the add-on upgraded; like the other checks of stage 0,
it acts from the upgrade after the one that adds it.

**First upgrade into the staged release.** The first phase of an upgrade (stage 0, the
restore point, the stop and the checkout) always runs from the installed release. Coming
from a release without staged upgrades (1.9.0 and earlier, including 1.8.0), that is the
old first phase: it takes a restore point unless `--no-backup` is given, but checks no
backup key, takes no write lock and accepts no `--identity`, `--stage` or `--addon-path`.
Start it as before, `upgrade --version=X.Y.Z -y`. The target's second phase then takes the
run over: it records the restore point the old phase took as R0, switches the write lock on,
plans the module stages against the target's add-on check and suite matrix (each module
stays, or with `--force` is blocked) and runs stages 2 to 8 as usual; the upgrade exits 0
when they pass. Upgrade the modules afterwards with `addon upgrade`. If the old phase ran
with `--no-backup`, there is no R0: the second phase stops before any migration, with the
stack stopped and the configuration unchanged, and names the way back
(`stop --clean-up --addons`, `git checkout` of the previous tag, `setup --help`,
`start --addons`); run the upgrade again without `--no-backup`. Every later upgrade runs all
stages, the key check included, from its first phase.

**Checks that act from the upgrade after the one that adds them.** The first phase is the
installed release's, so a check or an option added to the first phase works only in upgrades
that start from the release that has it. The upgrade from 1.11.x to 1.12.0 starts from the
installed first phase and therefore lacks these; check them by hand beforehand:

- The stop at an incomplete restore point R0, and `--exclude-volume` of `upgrade` and
  `backup`. An installed first phase without them takes R0 as before: an archive that could
  not be written (the backup target is full) does not stop the upgrade, and the option is
  refused as an unknown option (exit code 2). Run `papaia-ctl backup` first, with room for
  the volumes at the target, and go on only when it ends without `backup completed with
  errors` (`restore --list` shows the result `partial`).
- The preflight for `REVERSE_PROXY_PROVIDER=external_proxy` across the 1.10 line and
  `--external-proxy-checked`. Only an upgrade that starts from a release older than 1.10
  crosses that line, and the installed first phase of such a release neither stops nor
  accepts the option (unknown option, exit code 2). Before that upgrade, move the proxy off
  the core ports as described under [External reverse proxy](#external-reverse-proxy).
- The warning for an add-on with a step due in `module-actions.pending`. An installed first
  phase without it says nothing; before the upgrade run `papaia-ctl doctor state_epoch` and
  settle such a step with `papaia-ctl addon start <name>`, or upgrade the add-on (see
  *Add-ons that do not start*).

The stop at an incomplete R0 and `--exclude-volume` apply from the first upgrade that starts
from 1.12.0 on.

**Migrations.** A release may ship scripts in `tools/migrations/` that adapt an
existing config bundle to a change the render pass cannot express on its own. Every
release carries the complete set, so a jump from 1.0.0 to 1.9.0 runs the 1.1.0 … 1.9.0
steps in between, in order. Applied migrations are recorded in
`$PAPAIA_CONFIG_DIR/migrations/applied.json` and never run twice. If one fails, the
upgrade stops and prints the commands to return to the previous release; fixing the
cause and re-running skips everything that already succeeded. The contract for writing
one is documented in [`tools/migrations/README.md`](tools/migrations/README.md).

**Distributed installations** are upgraded as a whole: every node has to answer, a restore
point of the whole installation is taken, the installation is locked and stopped on every node,
every node gets the release, each migration runs on the node whose data it reshapes, and the
installation starts again in order. Until the upgrade has finished — and whenever a node runs
another release than the controller — `start`, `backup`, `setup` and the add-on commands refuse
with the reason. `upgrade` and the way back (`restore`) still work, and `start --unlock` releases
the lock after an upgrade abandoned without a restore point. A failure names the way back for
the controller and for every node. See [docs/distributed.md](docs/distributed.md#upgrades).

### `rollback`

```bash
tools/papaia-ctl rollback [--restore-point=R0] [--identity=FILE|-] [--accept-data-loss] [-y] \
  [--insecure-images] [--config-dir=PATH]
```

Goes back to restore point R0 of the last upgrade in one command, the command a failed
upgrade names. It reads the run from `state/upgrade.json`, takes the stack down, checks out the
release tag the upgrade started from, and hands over to that release's `papaia-ctl`, which runs
`restore --restore-point=R0 --restart-clean` (the add-ons' erasure journals and the
post-restore step run before any add-on starts again, with the trigger `rollback`), ends the
run, removes the write lock and the rollback key, and finishes with `doctor`.

- **Key.** While the upgrade's rollback key exists (see *Rollback key* under
  [`upgrade`](#upgrade)), no operator key is needed. After its window, after
  `upgrade --finalize`, or for an upgrade without one, pass the backup key of a recipient
  with `--identity=FILE` or `--identity=-` (standard input, together with `-y`). Before
  anything changes, the key must open every archive of R0 and each archive must still match
  its checksum; otherwise the command stops with exit 2 and nothing changed.
- **Teardown.** After the confirmation and before the checkout moves, the running release takes
  the core and its active add-ons down with `stop --clean-up --addons`. Whatever Docker still
  lists for the Compose projects of this installation (a service of a profile switched off since,
  leftovers of an interrupted upgrade, the network of an add-on stopped before) is then stopped
  and removed as well, with the networks, never a volume and never another project. The older
  release does not know the services and add-ons that came later and could leave a network of
  them; with `PAPAIA_SUBNET_POOL` its start refuses over the network of such an add-on. When a
  container cannot be removed, or a network of an add-on that R0 does not hold, the command stops
  with exit 3 before the checkout, names what is still there and how to go on; the same
  `rollback` again finishes it. A network of the core
  that a container of your own still uses stays and is named. Of an add-on you removed before only
  the networks go, and only when its Compose project has no container any more; otherwise they
  stay and are named.
- **Volumes only the newer release knows.** `restore --restart-clean` of the older release deletes
  the volumes its own Compose files declare. The volumes of the core that neither R0 nor that
  release knows (a service or profile that came with the upgrade, such as the database of
  agentgateway or of the profile `memory`) are named before the confirmation and deleted for good
  once the checkout has moved; until then `rollback` keeps every volume, so you can still stay on
  the newer release. A module's own copy of its erasure journal (`work-erasure`) stays and is
  named; a volume without the Compose labels of the core stays as well. When a volume cannot be
  deleted, or the volumes cannot be told apart, the command says so with the `docker volume`
  command to use and goes on. The way back step by step deletes none of them.
- **Add-ons installed after the upgrade.** R0 does not hold them. The command names them before
  the confirmation, with their volumes: they are not installed afterwards, and their data is
  deleted. Volumes without the labels of Compose, which a restore of an earlier release made, are
  deleted by name like those of [`addon uninstall --purge-data`](#deleting-the-data-of-an-add-on),
  once the checkout has moved. A volume that R0 or another add-on names, that the label of another
  Compose project claims, or that only its name points to stays and is named with the reason. An
  add-on's own copy of its erasure journal stays when the older release keeps it.
- **Data written after the upgrade.** For an upgrade that already finished, the
  installation accepted writes after it; they are lost. `rollback` says so and needs
  `--accept-data-loss` (or typing `ja` at a terminal); `-y` does not replace it. While an
  upgrade is not finished the write lock kept every write out, so no such confirmation is
  asked.
- **Back to 1.15.0: ignore the warning `state_epoch`.** With the profile `lifecycle` on, `doctor` of
  1.15.0 reports after a rollback or a `restore` "a returned snapshot is not finished; run
  'papaia-ctl recover-snapshot'"; `rollback` says so before the confirmation. The start gate has
  replayed the erasure journal once after the restore, and 1.15.0 does not count that as part of it.
  Do not run `recover-snapshot` unless a snapshot of the VM or of a volume really came back: with
  papaia Flow 0.1.0 it fails and Flow stays down, and it deletes the rollback key of an upgrade. The
  warning can stay after the next upgrade, until the next `restore`; it can be ignored there as
  well.
- **From 1.14.0 to 1.13.0.** A rollback needs steps by hand. With the profile `lifecycle` on, it
  deactivates every account whose password ever changed or that ever lost a role, often all
  administrators: switch the profile off before the upgrade, never between the upgrade and the
  rollback. With the profile off (the default), accounts deactivated since the upgrade are active
  again, and papaia-flow, papaia-data and papaia-studio do not start until the profile is on. The
  steps are in
  [docs/de/wiederherstellung.md](docs/de/wiederherstellung.md#rückweg-von-1140-auf-1130).
- `--restore-point` may only name R0 of the run; any other point is restored with
  [`restore`](#restore).
- Not available for a distributed installation, and only back to a release that has the
  `rollback` command; otherwise it prints the steps (checkout, `restore`) and changes
  nothing.

Exit codes: `0` rolled back and `doctor` passed, `2` refused before any change, `3` the
rollback stopped or `doctor` reports a failure afterwards.

### `uninstall`

```bash
tools/papaia-ctl uninstall [--clean-up] [--addons] [-y] [--config-dir=PATH]
```

Stops and removes all core containers, then **permanently deletes the config directory**.
Prompts for confirmation; `-y` / `--yes` skips the prompt. `--addons` stops and removes
active add-on containers first.

`--clean-up` also removes the Docker volumes and networks of the core, those of **every
profile, also one switched off before** (the database and keys of the connection registry
after `connect` was switched off, for one). The core is taken down with every profile the
Compose files declare (the list `docker compose config --profiles` prints) and with the core
overrides, as `docker compose down -v --remove-orphans`. Then every volume and network that
still carries the label `com.docker.compose.project=<project>` of this installation is removed
and named, and so is a volume without that label which the core's Compose files declare (a
restore before 1.16.0 created its volumes that way). Resources of other Compose projects, among
them the add-ons' own projects, are not touched, and nothing is pruned; the volumes of active
add-ons go only with `--addons` as well, those of one add-on with `addon uninstall <name>
--purge-data`. A volume that no Compose file declares and that only begins with the project's name
is named and left alone.
A volume or network that cannot be removed (a container of another project still uses it)
makes `uninstall` exit 1 with its name and the `docker volume rm` or `docker network rm` that
removes it; the config directory is then kept, so the same command can run again.

Some data below the config directory is written by containers as root (the Nginx Proxy Manager
database and certificates in `infra/nginx/nginx-data/`, for one). What the operator cannot
delete is deleted through a short-lived `alpine:3` container that mounts the directory. If that
fails too, `uninstall` exits 1 and names the directory and the `sudo rm -rf` that removes it.
It never does this for `/` or for a directory that is or contains the home directory or the
papaia checkout.

### `backup`

```bash
tools/papaia-ctl backup [--backup-dir=PATH] [--keep=N] [--retention-period-days=N]
                        [--only=SELECTOR[,SELECTOR]] [--exclude-volume=NAME[,NAME]]
                        [--config-dir=PATH]
tools/papaia-ctl backup recipients list|add|remove [--name=NAME] [--key=age1...]
tools/papaia-ctl backup keys generate [--names=betrieb,notfall]
tools/papaia-ctl backup target init|check [--backup-dir=PATH]
tools/papaia-ctl backup key-check --identity=FILE|- [--restore-point=ID] [--from=PATH]
```

Every archive is encrypted with [age](https://age-encryption.org/v1) to the public keys in
`PAPAIA_BACKUP_RECIPIENTS` of the root `.env` before it reaches the target; a backup without a
recipient is refused, never written unencrypted. The private keys are never stored by
papaia-ctl: not in the configuration directory, not in an archive, not at the target. The
encryption uses the OpenSSL library of the Python interpreter papaia-ctl already runs with, so
nothing else has to be installed. See [Backup keys and target](#backup-keys-and-target) below.

Archives the complete installation into a timestamped subdirectory of the backup location:

- **`$PAPAIA_CONFIG_DIR`** in full — this also captures the Nginx Proxy Manager database and the
  Let's Encrypt certificates, which are bind mounts underneath it rather than named volumes.
  The platform halt (`state/`, see [`halt`](#halt)) stays out, and `restore` keeps it as it is
  on the host.
- **every named volume of the core stack**, resolved from the compose files and prefixed with the
  configured `COMPOSE_PROJECT_NAME`.
- **every named volume of an active add-on**, plus the host directories it bind-mounts for user
  data. An add-on that only talks to an existing external instance owns no volumes, so that
  external instance is never pulled into the backup.

  papaia-manager runs a backup in a container that sees `PAPAIA_WORKSPACE_DIR`,
  `PAPAIA_CONFIG_DIR` and `PAPAIA_BACKUP_DIR` only. A data folder elsewhere on the host is not in
  such a restore point: the run warns and names it, its manifest and the catalogue list it under
  `missing_dirs`, and [`doctor`](#doctor) (`addon_data`) reports it. The result stays `ok`. Keep
  data folders below `PAPAIA_WORKSPACE_DIR`, or start the backup on the host.

Never archived, whatever a manifest says: the delegation keys of the assistant and of flow
(`assist-delegation-key`, `flow-delegation-key`), the signing key of the revocation list
(`papaia-lifecycle-key`), the local copy of the erasure journal (`papaia-erasure`), the rollback
keys of an upgrade (`state/rollback/` in the config directory) and the key of the test stack's
hosted model. A restored installation therefore makes new keys, and delegations issued before
the backup stop being valid. An add-on declares further volumes to leave out in its manifest
(contract generation 13), each with a reason:

```yaml
volumes:
  - name: flow-db
    backup: include
  - name: flow-cache
    backup: exclude
    reason: rebuilt from the database at start
```

A declaration that does not parse, names a volume the add-on's compose file does not declare,
or includes one of the key volumes above stops the backup. While an archive is written, its
stream is read once more: a file under `state/rollback/`, the hosted model's key, or any file
holding a private age key (`AGE-SECRET-KEY-1...`, in any case) fails that archive and nothing
of it is kept. This scan reads every file as stored, so a key inside a nested archive or
compressed file is not seen; the exclusion by volume and path is the first line of defence.
The manifest lists what was left out under `excluded`, with the reason.

| Flag | Default | Purpose |
|---|---|---|
| `--backup-dir=PATH` | `PAPAIA_BACKUP_DIR` from the root `.env` | Where to write this backup; must be a confirmed target (`backup target init`) |
| `--keep=N` | _(no pruning)_ | Keep the N newest usable restore points and delete older ones; failed runs never push a good point out. `--keep=7` with a daily run keeps a week |
| `--retention-period-days=N` | _(no pruning)_ | Delete restore points older than N days and drop their catalogue entries |
| `--only=SELECTOR[,SELECTOR]` | _(whole installation)_ | Archive only the selected units: the volumes and writable data directories owned by `addon:NAME`, the volumes of `module:NAME`, or one `volume:NAME`; the prefix is mandatory. In a distributed installation `node:NAME` selects everything of one node. The config directory is not part of it. A selector that matches nothing exits with code 2 and writes no archive |
| `--exclude-volume=NAME[,NAME]` | _(none)_ | Leave named volumes out of this restore point on purpose, for data that fills itself again, such as the model cache `papaia_localai-models`. The name is the one the backup prints (`volume papaia_localai-models (core)`); a name that is not a volume of this backup is refused (exit code 2, nothing written). The restore point does not hold these volumes: `restore` does not bring their data back, `restore --restart-clean` and so a `rollback` delete them, and their service downloads again. The manifest lists them under `excluded`, and `restore` and `rollback` name them before they replace anything. Not in a distributed installation |
| `--config-dir=PATH` | `../papaia-config` | Config directory location |

**When an archive fails.** The run goes on with the other archives and ends with `backup
completed with errors`, naming the archives the point lacks (exit code 0, result `partial`, which
`restore --list` shows). The cause is named on the line of the failed archive: an archive is
written to the backup target only (`<archive>.part`, renamed when it is complete); nothing of it
passes through a temporary directory of the host. `cannot write …: No space left on device` means
the file system of the target is full or its quota is used up, and the message names the path and
the room left. The `broken pipe` that `tar` reports in the same breath is only the consequence.
Before the first archive, the backup warns when the volumes it is about to read hold more than the
target has room for. `upgrade` does not go on with such a point (see [`upgrade`](#upgrade)).

In a distributed installation the restore point is written on the controller as well: every
node's volumes, the state a remote node keeps (the proxy's database and certificates) and the
data of the add-ons placed on it are streamed into it, and each artifact records its `node`.
The nodes are archived one after another, so the result is not one moment across nodes; see
[docs/distributed.md](docs/distributed.md#backups).

Backups run **hot** — nothing is stopped. Because copying a live database directory would
otherwise capture it mid-transaction, the containers writing to a volume are paused for the
duration of that one archive and unpaused immediately afterwards, including when the archive
fails or the run is interrupted. The audit database is archived last, after everything that
delivers to it; what to do about its sources after a restore is in
[docs/audit.md](docs/audit.md#a-source-that-started-over-audit-continue).

The backup location holds one directory per restore point plus two shared files:

```
$PAPAIA_BACKUP_DIR/
├── .papaia-target              # this installation's id: confirms the directory as its target
├── backup.yaml                 # catalogue: id, path, size in MB, result, recipients
├── backup.log                  # one line per backup / restore, with its result
├── latest/
│   ├── RELEASE                 # copy of the RELEASE of the newest good point
│   └── POINT                   # its id
└── 2026-07-30_14-05-33/
    ├── RELEASE                 # unencrypted: core tag, suite, installation id (no person, no key)
    ├── manifest.yaml           # archive per volume or path, its SHA-256, recipients, exclusions
    ├── checksums.tsv           # SHA-256 of each encrypted archive as it was written
    ├── papaia-config.tar.gz.age
    ├── volumes/*.tar.gz.age
    └── binds/*.tar.gz.age
```

Each `.tar.gz.age` file opens with the `age` command and one of the private keys
(`age -d -i key.txt FILE | tar tzf -`). `restore` in this version reads unencrypted restore
points only; for an encrypted one it stops with exit code 2, names the point and its
recipients, and changes nothing.

`RELEASE` is plain text, readable with any editor or file browser, so after the loss of the
host the release to check out is known before there is a checkout:

```
id: 2026-07-30_14-05-33
tag: v1.10.0
suite: 1.10.0
installation_id: 6f1c…
```

`latest/` names the newest restore point of the whole installation with result `ok`; `backup`,
`backup-delete` and the retention run move it. `restore --restore-point=latest` restores that
point.

Restore-point ids use local time, so they line up with what an incident timeline says;
`created_at` in the catalogue is UTC so sorting and retention stay unambiguous.

A scoped backup (`--only`) is a restore point of its own: it holds the selected units and nothing
else, records them as `scope` in its manifest and catalogue entry, and `restore --list` shows
the scope next to the result (`all` for a backup of the whole installation). Restore it with
`restore-scoped --only=...`; a plain `restore` of it is refused with exit code 2, because that
would take the stack down and replace a configuration directory the snapshot does not hold. A
plain `restore` without `--restore-point` skips scoped backups when it picks the newest one.
The backup id is printed in the same line as for a full backup
(`backup complete: <id> (...)`), so a caller can capture it.

A run whose archives partly failed is recorded as `partial` and is never selected automatically
by `restore`. Volumes that a compose file declares but that were never created (a disabled
profile) are reported and skipped rather than failing the run.

### Backup keys and target

**Keys.** `backup keys generate` makes two key pairs, `betrieb` (operations) and `notfall`
(emergency), on a terminal only. The private keys are shown once and not stored; the command
stores the two public keys only after the last eight characters of the first private key were
typed back. Keep the two apart (operations at hand, emergency in a safe). A key made elsewhere
(`age-keygen`, a hardware token's recipient) is added with
`backup recipients add --name=NAME --key=age1...`. Changes apply from the next backup on.
`backup recipients remove --name=NAME` lists the restore points that stay readable with the
removed key, with the date the newest of them was taken, until retention or `backup-delete`
removes them; the last recipient cannot be removed. A run with a single recipient warns: a lost key then makes every point unreadable.

**Key check.** `backup key-check --identity=-` reads a private key from standard input (or
`--identity=FILE`, also a passphrase-protected identity file, whose passphrase is asked on the
terminal), opens the header of the newest encrypted restore point with it and names the
recipient it belongs to. Nothing is restored and the key is never written to disk; the date of
the check is recorded per recipient in `backup-key-check.yaml` of the config directory. Check
the emergency key right after generating it and then at least every 180 days.

If a key is lost: add a new recipient at once, remove the lost one, take a new backup and run
`key-check` with the new key. Older points stay readable only with the other recipient's key;
without one they are lost.

**Target.** There is no default target. A directory (local disk, NFS or SMB mount) becomes the
backup target once `backup target init --backup-dir=PATH` wrote `.papaia-target` with this
installation's id (`installation-id` in the config directory, made on first use). `backup`
stops with exit code 3 and writes nothing when the directory does not exist, has no
`.papaia-target` (an unmounted share looks like this), belongs to another installation, or has
less free space than twice the last complete restore point. The id travels with the config
directory, so a restore on another host recognises the same target. Keep a copy of the target
off-site (3-2-1 rule); the keys are not needed to copy it.

**Schedule.** papaia-manager schedules backups on its Backup page. Without the manager, a
systemd timer runs one backup a day and keeps seven:

```ini
# /etc/systemd/system/papaia-backup.service
[Unit]
Description=papaia backup
[Service]
Type=oneshot
WorkingDirectory=/srv/papaia/workspace/papaia
ExecStart=/srv/papaia/workspace/papaia/tools/papaia-ctl backup --keep=7

# /etc/systemd/system/papaia-backup.timer
[Unit]
Description=papaia backup, daily at 02:30
[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now papaia-backup.timer`. A failed run exits non-zero, which
`systemctl status papaia-backup` and the journal show; `backup.log` at the target has one line
per run with its result.

### `backup-delete`

```bash
tools/papaia-ctl backup-delete --restore-point=ID [--restore-point=ID ...] [--backup-dir=PATH] \
                               [-y] [--config-dir=PATH]
```

Removes specific restore points — the snapshot directory and its `backup.yaml` entry — when
the age-based `--retention-period-days` of `backup` is too blunt (a single known-bad snapshot,
or reclaiming space without moving the retention window).

| Flag | Default | Purpose |
|---|---|---|
| `--restore-point=ID` | _(required)_ | Restore point to delete. Repeatable, and each value may be a comma-separated list |
| `--backup-dir=PATH` | `PAPAIA_BACKUP_DIR` from the root `.env` | Where the restore points live |
| `-y` / `--yes` | _(prompt)_ | Skip the confirmation prompt |
| `--config-dir=PATH` | `../papaia-config` | Config directory location |

Every id is checked against the catalogue first: one unknown id aborts the whole call and
nothing is removed. Only a directory that is catalogued **and** located inside the backup
directory is deleted — a snapshot moved elsewhere loses its catalogue entry but is left on
disk. The running stack is not touched. Each deletion adds a `delete` line to `backup.log`.

### `restore`

```bash
tools/papaia-ctl restore [--from=PATH] [--restore-point=ID|latest] [--list] [--identity=FILE|-]
                         [--only=SELECTOR[,SELECTOR]] [--restart-clean] [--no-restart]
                         [--insecure-images] [-y] [--config-dir=PATH]
```

| Flag | Default | Purpose |
|---|---|---|
| `--from=PATH` | `PAPAIA_BACKUP_DIR` from the root `.env` | The backup target to read restore points from; required on a host without a setup (see below) |
| `--restore-point=ID\|latest` | _(most recent usable)_ | Which restore point to restore, as listed by `--list`; `latest` is the newest point of the whole installation with result `ok` |
| `--list` | — | Print the available restore points and exit |
| `--identity=FILE\|-` | — | The private backup key (`AGE-SECRET-KEY-1...`) of one recipient of the restore point, from a key file or, with `-`, from standard input; a passphrase-protected key file asks for its passphrase once. Required for an encrypted restore point |
| `--only=SELECTOR[,SELECTOR]` | _(whole snapshot)_ | Restore only the selected units and scope the teardown and restart to them. Each `SELECTOR` is `module:NAME`, `addon:NAME` or `volume:NAME` (in a distributed installation also `node:NAME`); the prefix is mandatory. Cannot be combined with `--restart-clean`, and is refused for a selection that touches the config directory or resolves to the `manager` profile |
| `--restart-clean` | — | Delete the named volumes during the teardown as well, so nothing survives that is not in the restore point |
| `--no-restart` | — | Do not touch the running stack at all |
| `--insecure-images` | — | Skip the image check of the containers this restore starts again, for this one command (single host; see [Image pinning and signatures](#image-pinning-and-signatures)) |
| `-y` / `--yes` | — | Skip the confirmation prompt (required in non-interactive contexts) |

By default the stack is **torn down before and brought up after** the restore: containers are
removed (`docker compose down`, without `-v`, so the volumes being repopulated survive) and
recreated. Removing them is not optional. Writing into a volume underneath a live process
corrupts both, and — more subtly — most core services bind-mount individual *files* out of
`$PAPAIA_CONFIG_DIR` (`searxng/settings.yml`, `keycloak.conf`, `librechat.yaml`, …). A container
that is merely stopped keeps the mount source it was created with, pinned to the inode behind it;
restoring the config directory replaces those files, and starting the container again then fails
in the daemon with `error mounting … no such file or directory`. Only a recreated container
resolves its bind sources afresh and picks the restored files up.

`--restart-clean` additionally deletes the named volumes (`docker compose down -v`) before the
restore, so a volume that is not part of the restore point does not survive it — that data is
gone permanently. `--no-restart` skips the lifecycle handling entirely; if it is combined with
`--restart-clean` it wins, and the restore proceeds with the stack untouched.

`--only` narrows the operation to the units you name instead of unpacking the whole snapshot.
A selector is `module:NAME` (a service group such as `librechat`), `addon:NAME` (an installed
add-on) or `volume:NAME` (one named volume); the prefix is required because a bare name like
`librechat` is at once a module, a service, a profile and the prefix of several volumes. Only
the Compose profiles and add-ons the selection resolves to are torn down and brought back up —
everything else keeps serving — and a volume still in use after that scoped teardown is skipped
rather than wiped. Add-ons are restarted before the core, matching `start --addons`. The
selection is read from a manifest written as `version: 2`, which records the `project`,
`module`, `services` and `profiles` behind every artifact; an older `version: 1` manifest still
restores, but only as a whole.

The config directory is restored into the config directory currently in use, not the path
recorded at backup time, so a snapshot can be replayed onto a host that keeps its bundle
elsewhere. A bind-mount directory of an installed add-on that is missing, as on a new host, is
created and restored with its owner and mode. The `deployment.yaml` of the restore point decides
whether the add-on is installed; with `--only`, the one in use. The directory of an add-on that is
not installed is skipped with a warning. A directory that cannot be created counts as a failed
artifact and is named. A restore point holds each directory at the path it had then: one from
before the directory was moved puts it back at the old path. **With `--only`, the add-on then
does not see that data**: its `.env` is not restored and names the new path. `restore` warns about
it before it asks. Take a new backup after the move, or restore the whole point.

In a distributed installation, `restore` stops only what it replaces. `--only=node:NAME` puts
back the data of one node, stops and starts only the services there whose data it replaces,
and touches no other node. A whole restore stops every node, puts the controller's
configuration back, hands every node its bundle and release, writes back each node's data and
starts the installation. A restore point taken of a single host is refused in a distributed
installation, and the other way round. `--restart-clean` is not available there.

**Encrypted restore points.** A restore point written to recipients (every backup since
encryption, see [Backup keys and target](#backup-keys-and-target)) is restored only with the
private key of one of them. Without `--identity` the restore stops with exit code 2 and
`The key for restore point <id> is missing (recipients: <name> <age1...>, ...)`, before anything
is touched; it never starts with new keys in place of the old ones. With a key, every archive the
restore will unpack is checked first: the key opens it, and the file still has the SHA-256 the
manifest recorded. A key that is no recipient (exit 2) or a changed or missing archive (exit 3)
stops the restore at that point, again with nothing changed. Each archive is then decrypted into
the stream the sidecar unpacks, so neither the key nor a decrypted archive is written to disk;
the key is not put into an argument, the environment or a log either. With `--identity=-`
standard input carries the key and cannot answer the confirmation, so the restore needs `-y`
and otherwise stops with exit code 2 before the key is read:

```bash
tools/papaia-ctl restore --restore-point=<ID> --identity=- -y   # paste the key, then Ctrl-D
```

**Deletions survive the restore.** A restore point brings back everything a module deleted after
it was taken. Each module therefore keeps an erasure journal at the backup target
(`$PAPAIA_BACKUP_DIR/erasure-journal/<module>.jsonl`, references only, no content), and the
restore has every module apply it again before the module serves anything. A module declares
this as the reserved action `erasure-replay` under `actions:` (contract generation 14); a holder
of delegations also declares `post-restore` (new sealing key, emptied delegations, halted
triggers and runs). After writing the restore point, `restore` records the actions of every
active add-on of the restore (a scoped restore: of the selected add-ons) in
`$PAPAIA_CONFIG_DIR/module-actions.pending`. Before an add-on starts — in `start`, in the
restart of a scoped restore and in `addon start` — each due action runs as `docker compose run
--rm <service> <args>` in the add-on's project, which starts the add-on's databases and no other
service, with `PAPAIA_ERASURE_TRIGGER` (`restore`, or `rollback` for `addon rollback
--restore-data`) and the restore's `PAPAIA_CORRELATION_ID` in its environment. The journal runs
first, then the holder's step, then the add-on starts. An action that fails keeps its add-on down
and stays due: the next `start --addons` or `addon start <name>` runs it again first (the actions
are idempotent). A pending file that cannot be read keeps every add-on with a pending step down;
a scoped restore does not replace it either (it may hold steps of add-ons outside the selection)
and stops with exit code 3 without starting the stack. Only a whole restore replaces it.
`addon run` neither lists nor runs these two actions. Each run is one row
(`module_action_run`, with add-on, action, trigger, restore point and exit code) in the host's
audit journal `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`. The journals of the core itself
(accounts, chat, model gateway) are not applied here. The core start gate applies them when
its own state is older than they are: after a snapshot, on a new host and with
`--restart-clean`. A restore without that flag keeps the service's volume; when it writes
Keycloak's database (whole or with `--only`), `papaia-ctl` sets that state back to what the
restore point holds, and the gate applies the later entries before the platform opens
([docs/lifecycle.md](docs/lifecycle.md#core-start-gate)). `start` deletes revoked module
keys again
([docs/model-gateway.md](docs/model-gateway.md#revocation-and-the-erasure-journal)).
Passwords, roles, pairings and secrets changed since the point are back as they were; repeat
those changes.

**Without the `lifecycle` profile** there is no journal at the backup target. The module then
applies the copy it keeps itself, if its version can. Otherwise the add-on starts and
`papaia-ctl` warns that what was deleted in it since the restore point may be back; `doctor`
repeats it until you confirm with
`papaia-ctl erasure-journal accept-loss --module=<name> --confirm`. After `--restart-clean` and
`rollback` that is so unless the add-on names the volume of its copy (label
`de.fidonis.erasure.volume`), which they then keep. An add-on whose journal
does lie at the target stays down until the profile is on. See
[docs/lifecycle.md](docs/lifecycle.md#restore-without-the-lifecycle-profile).

**Each module reaches its own journal alone.** With the `lifecycle` profile, the core creates
`<module>.jsonl` for every active add-on that writes a journal (empty, mode 0600, owned by the
account that owns `$PAPAIA_CONFIG_DIR`) and mounts that one file read-write into the add-on's
writer services: the services of the reserved actions `erasure-replay` and `person-erase` and
the service behind its personal-area entry (`exposes` kind `me`). They find it at
`/var/lib/papaia-backup/erasure-journal/<module>.jsonl`, inside an empty folder of their own
(tmpfs); run them as that account. The override is
`$PAPAIA_CONFIG_DIR/overrides/addons/docker-compose.<name>-erasure-journal.override.yml`, applied
by `addon start` like the other add-on overrides. No add-on sees the journal of another one,
`epoch` or the journals of the core; only `papaia-lifecycle` mounts the folder read-write.
`papaia-manager` mounts the backup target read-write for its restore points; while the
`lifecycle` profile is on, `render` mounts the journal folder read-only over it
(`$PAPAIA_CONFIG_DIR/overrides/docker-compose.manager-erasure-journal.override.yml`). For an
add-on with a new journal installed from the manager, papaia-ctl there has `papaia-lifecycle`
create the empty journal (`lifecycle.py journal-create` through `docker exec`, the name as JSON
on stdin); only while `papaia-lifecycle` does not run does it need one `papaia-ctl addon start
<name>` on the host. An add-on whose own compose file mounts `PAPAIA_BACKUP_DIR` or anything under `erasure-journal` is
refused by the compatibility gate, even with `--force`. A link, a second name, a file of another
account or one that others can write in place of a journal stops `render` (and with it `setup`
and `start`). `doctor erasure_journal` reports a container that can write the folder, the
target or a file not its own, and a line of one module in the journal of another (the replay
refuses such a journal). Root on the host can still change every file; the mirror outside the
house and the audit trail are the anchors against that.

**The release of the point.** A whole restore replaces the configuration the checkout renders
from, so it stops with exit code 2, before the key is asked for and before anything is touched,
when the checkout is another release than the point's `RELEASE` names; the message names the
command, for example `git checkout v1.10.0`. While a stack runs here, stop it before that
checkout with `papaia-ctl stop --clean-up --addons`: an older release does not know every service
and add-on of a newer one and can leave networks of them. The message itself does not mention that
stop. Unlike `rollback`, `stop` does not look for leftovers by Compose's project label, so check
with `docker ps --all --filter label=com.docker.compose.project=<project>` that no service of a
profile switched off since is still there. A scoped restore only warns. A point taken
before `RELEASE` files existed is restored with a warning.

**After the loss of the host.** When only the backup target and a backup key are left:

1. Mount the target on the new host and read the tag from `<target>/latest/RELEASE`.
2. `git clone --branch <tag> https://github.com/Fidonis/papaia.git` (and the add-on checkouts
   at the paths the installation used, see `addons` in the point's `manifest.yaml`).
3. `tools/papaia-ctl restore --from=<target> --restore-point=latest --identity=- -y`, paste the
   key, then Ctrl-D. On the new checkout `restore` first builds the runtime environment of
   `papaia-ctl` (it needs the package index or the mirror, see
   [Prerequisites](#prerequisites)).
4. `tools/papaia-ctl doctor`.

Without a setup, `restore` needs `--from` and restores the whole point only (no `--only`); the
target must hold `.papaia-target`, and a point whose `RELEASE` names another installation than
the target is refused. Nothing is stopped first, the configuration directory comes from the
point, and the erasure journals at the target and `post-restore` run before the modules start,
as in every restore. Base domain, app domain and issuer URL must stay the same; TLS material
comes from the point.

**Erasure probe.** After the modules started again, `restore` checks that what was deleted
since the point did not come back: for each journal at the target, the entries written at or
after the point's `created_at` name objects the point brought back. A module passes when its
`erasure-replay` of this restore is in the audit journal (same correlation id and restore point,
exit code 0) and nothing is left due; it fails when no installed add-on replays the journal, the
add-on declares no `erasure-replay`, the replay did not run or failed, or the journal cannot be
read. A scoped restore checks the selected add-ons only. The journals of the core itself
(`identity`, `core-chat`, `model-gateway`) are listed only: a person erased since the point is
back in the core until you erase that person again (`papaia-ctl person erase`). One line
per module (`erasure probe: <module> pass|fail|core (<n> journaled since the point): <reason>`),
one audit row `erasure_probe` and `erasure_probe=pass|open|fail` in `backup.log`. `open` names an
add-on that started without its deletions applied (see above); it does not fail the restore.
When the probe fails,
`restore` exits with code 3. With `--no-restart` the probe does not run.

**Erasure check.** After the probe, and after `rollback` and `recover-snapshot`, the restore
runs `papaia-ctl person verify-erasures` once the start gate has replayed the journal (with the
`lifecycle` profile): an account the journal `identity` deleted that exists again, a
deactivation or group removal since the point that is undone, and the data of erased persons
in every add-on that declares the check action `erasure-verify`. Counts and journal seqs
only, one audit row `erasure_verify`. With findings the core start gate stays closed; the
check looks again for two minutes and opens it when nothing is back any more. Otherwise
`restore` ends with a warning and exit code 3 although the data is restored: run
`papaia-ctl person verify-erasures` first. A clean run opens the platform; what is still back
is erased again, or an administrator acknowledges with
`papaia-ctl person verify-erasures --ack --reason=<text>`. When the output says that the platform
could not be held closed, users may get in: run `papaia-ctl start`, then the check again.
Run it by hand at any time; see
[docs/person-requests.md](docs/person-requests.md#erasure-check-after-a-restore).

**How long it took.** `restore` prints `Restore took N s` (from the confirmation to the stack
being up again: the measured recovery time), logs `duration=Ns` and
`module_actions=ok|pending|none` in `backup.log` (with `result=partial` when the stack or an
add-on did not start again, although everything was written), and writes one audit row `restore_applied`
with `duration_s`, the result, the artifact count and the state of `post-restore` and of the
module actions.

**Restoring next to the running installation (second compose project).** To try a restore point
without touching the installation it was taken of, restore it into a second installation in its
own Docker engine (a second host or a virtual machine), with its own checkout and configuration
directory: `setup` there without `start`, then
`restore --from=<copy of the target> --restore-point=<ID> --identity=- -y`, then `doctor`.
The time from the restore command to `doctor` passing is the recovery time. The restore writes
the volumes under the names recorded in the point and takes over the configuration of the
point, including `COMPOSE_PROJECT_NAME`, host names and ports, so it must not share a Docker
engine with the original: on the same engine it would write into that installation's volumes.
After a whole teardown, a volume still in use by a container (of another project) is therefore
skipped with a warning rather than overwritten, and the restore ends `partial`.

Once anything was written, [`post-restore`](#post-restore) is pending — for a scoped restore
and with `--no-restart` as well, and so also for `addon rollback --restore-data`. `restore`
records it in `$PAPAIA_CONFIG_DIR/post-restore.pending` and starts Keycloak and its database
alone first, runs the step against them and starts the modules (core services and add-ons)
only after it succeeded. While the step is pending, every `start` does the same before the
first module, and `addon start` refuses. If the step fails (status 3), or the stack does not
come up again before it ran (the restart's status), `restore` logs `post_restore=failed` or
`post_restore=pending` in `backup.log` and prints the command that finishes it. With `--no-restart` the step runs
against the running Keycloak, which may still serve the replaced database from its cache, so
it stays pending and runs again at the next `start`.

### `post-restore`

```bash
tools/papaia-ctl post-restore [--since=EPOCH] [--config-dir=PATH]
```

| Flag | Default | Purpose |
|---|---|---|
| `--since=EPOCH` | _(now)_ | Unix time in seconds when the restore began, as `restore` prints it when the step failed |

A restore point brings back the Keycloak database as it was: sessions and delegations that
persons have revoked since are valid again. `post-restore` makes them unusable in the bundled
Keycloak, with the master admin:

1. The `papaia` realm's "not before" is set one second past the current time. Keycloak then
   refuses every token issued before, offline (refresh) tokens included, for every client;
   every person signs in again. A value that already lies past `--since` is left alone, and
   `realm sync` never writes it, so a later sync does not revive old tokens.
2. For every person, the consents of the two holders of delegations, `flow-engine` and
   `assist-gate`, that predate `--since` are removed (`DELETE /users/{id}/consents/{client}`),
   which also ends their offline sessions — a logout alone does not. A grant without a consent
   is judged by the start of its offline sessions; a grant whose age cannot be read is removed.
   Consents of other clients stay.

A second run with the same `--since` finds nothing to do and writes nothing; a delegation
granted after the restore survives it. Persons grant their delegations again. Every write is
one `papaia.audit/1` row in `$PAPAIA_CONFIG_DIR/audit/outbox/papaia-ctl.jsonl` (operations
`post_restore.not_before` and `post_restore.consent_delete`, one correlation id per run); a
refused write is a row with `result: error` and stops the run with status 1.

A successful run clears the pending step that `restore` recorded, unless `--since` lies before
the second recorded there.

The step does not replace the holders' own steps after a restore (a new sealing key, an
emptied delegation table, halted runs), which belong to each module. With
`AUTH_PROVIDER=external_oidc` there is no bundled Keycloak and the step does nothing: revoke
the sessions at the identity provider. It is not available in a distributed installation yet;
`restore` there says so.


### `recover-snapshot`

```bash
tools/papaia-ctl recover-snapshot [--insecure-images] [--config-dir=PATH]
```

After a VM or volume snapshot of the hypervisor came back (a state returned without
`restore`). The core start gate has kept the edge closed and replayed the account
sanctions; `recover-snapshot` does the rest, without the operator key and without a question:

1. Entries only the mirror of the erasure journal holds (see `backup mirror` below) go to the
   journal at the backup target. A target or mirror that cannot be read stops the command
   with status 3 before anything changes.
2. Every rollback key under `$PAPAIA_CONFIG_DIR/state/rollback/` is deleted: it came from the
   snapshot. A way back after an upgrade then needs `rollback --identity`.
3. The core `post-restore` (realm-wide "not before", the holders' consents) and every
   add-on's `erasure-replay` (deletions and revocations) and `post-restore` are marked due
   with the trigger `recover-snapshot`; the add-ons are stopped and `start --addons` runs
   the core step before the first add-on and each add-on's steps before it comes up. A
   failing step keeps that add-on down and the command ends with status 3; running it again
   repeats what is still due.
4. One line per add-on with the deletions and revocations applied again (when the add-on's
   `erasure-replay` prints its `erasure_replayed` row), one `papaia.audit/1` row
   (`recover_snapshot`, with the counts and the number of deleted rollback keys), a
   `recover` line in `backup.log`, and the generation of the journal's `epoch` recorded for
   `doctor state_epoch`.
5. `person verify-erasures` (the erasure check of `restore`): the time of a snapshot is not
   known, so deletions are compared over the whole journal and deactivations and group
   removals are counted as not compared.
6. `doctor` runs last; its status is the command's status.

`erasure-replay` runs only from `restore`, `rollback` and `recover-snapshot`; `addon run`
does not offer it. The operator procedure is in
[docs/de/wiederherstellung.md](docs/de/wiederherstellung.md#nach-dem-zurückspielen-recover-snapshot).

### `backup mirror`

```bash
tools/papaia-ctl backup mirror [--erasure-mirror=PATH|none] [--offsite-retention=DAYS]
```

A copy of the backup target kept outside the house carries an erasure journal that ends on
the day of the copy. The mirror keeps the journal in a second place: every `backup` appends
what the target holds and the mirror lacks (an append-only store works; a mirror that cannot
be written makes the backup `partial`), and `restore` and `recover-snapshot` bring the
entries only the mirror holds to the target before any module applies its journal. The mirror
keeps an entry until it is older than the oldest restore point plus 30 days and older than
`--offsite-retention` (default 90 days) plus 30 days. `PATH` is an absolute, mounted folder
outside the backup target, never created by papaia-ctl. Without values the command shows the
setting (`PAPAIA_ERASURE_MIRROR_DIR`, `PAPAIA_OFFSITE_RETENTION_DAYS` in the root `.env`).
Without a mirror `restore` prints the handbook sentence: deletions after the day of an
offsite copy come back, and `person erase` must be run again for the erasures since then.
### `halt`

```bash
tools/papaia-ctl halt set    [--reason=TEXT] [--config-dir=PATH]   # also: halt on
tools/papaia-ctl halt clear  --reason=TEXT [--config-dir=PATH]     # also: halt off
tools/papaia-ctl halt status [--json] [--config-dir=PATH]
```

The platform halt: one command on the host stops every write, send and delete of the
installation within 10 s, and model calls and everything else within 60 s. It writes
`$PAPAIA_CONFIG_DIR/state/halt.json`, needs neither Keycloak nor any other service and
outlasts a restart of every container. The model gateway refuses every request while it is
active; modules check it before each effect. Lifting it needs a reason. Setting, lifting and a
refused lift are `papaia.audit/1` rows of the host account. `backup` leaves the halt out and
`restore` keeps it as it is. Details: [docs/halt.md](docs/halt.md).

### `checks`

```bash
tools/papaia-ctl checks run   [--json] [--no-mail] [--all] [--config-dir=PATH]
tools/papaia-ctl checks list  [--json] [--config-dir=PATH]
sudo tools/papaia-ctl checks timer enable|disable   # status without sudo
```

Operator alerting: the checks the add-ons declare in their manifest (`checks:`) and the
core's own (unhealthy or restarting containers, disk space against `ALERT_DISK_PERCENT`,
certificates, a backup that ended partial or failed) run when they are due, and one digest
mail goes through the mail relay to `ALERT_MAIL_TO` for a new problem, again after `ALERT_REPEAT_HOURS` while it persists, and
once for its recovery; no mail while all is well. `checks timer enable` (root) writes and
starts the systemd timer `papaia-checks-<project>` that runs `checks run` every five
minutes; `doctor alerting` warns while `ALERT_MAIL_TO` is set and nothing runs the checks.
`ALERT_CHECKS_DISABLED` switches single checks off. The last result of every check is in
`$PAPAIA_CONFIG_DIR/platform/checks.json` (`papaia.checks/1`) for papaia-manager.
Details: [docs/alerting.md](docs/alerting.md).

### `settings`

```bash
tools/papaia-ctl settings show  [--json] [--config-dir=PATH]
tools/papaia-ctl settings set   <key> <value> [--config-dir=PATH]
tools/papaia-ctl settings unset <key> [--config-dir=PATH]
```

The settings of the installation that every module shows or obeys. They are kept in
`$PAPAIA_CONFIG_DIR/overlay/platform/` and published in the platform catalog
(`platform/services.json`, see [docs/architecture.md](docs/architecture.md), "Platform
catalog"), which modules read within 60 s:

| Key | Value | Default |
|---|---|---|
| `branding.name` | Name of the installation, 1 to 60 characters | `papAIa` |
| `branding.suffix` | Second line under the name, 1 to 60 characters | none |
| `branding.logo` | Path of a PNG, JPEG or WebP file of at most 1 MiB; copied to `platform/brand-logo`, and each module serves it under `/_kit/brand/logo` | none |
| `contact.name` | Contact point for users, 1 to 120 characters; named in every "no access" and "not allowed" message | none: modules show "Ansprechstelle nicht hinterlegt" |
| `contact.mail`, `contact.phone` | Mail address or phone number of the contact point (needs `contact.name`) | none |
| `approvals.four_eyes` | `on`: an approval in Studio, Data, Flow or the core needs a second person (role "Bestätigung" is enough), and the submitter cannot approve. `off`: the submitter may approve; the module marks the audit row `selbstfreigabe`. | `off`; always `on` in security profile `kritis` |
| `chat.default_tools` | The tools every new chat in LibreChat starts with: a comma-separated list of `webSearch`, `fileSearch`, `executeCode`, `memory` and `artifacts`, or `none` (see [render](#configuration--render-lifecycle)) | `webSearch,fileSearch`; web search only while its profile is on, and not in security profile `kritis` |
| `memory.company`, `memory.teams`, `memory.personal`, `memory.learning` | `on` or `off`: the levels of the [memory](docs/memory.md) and whether it learns from conversations; counts at the next request | `on`, learning `off` |
| `memory.modules`, `memory.modules_off` | whether modules may ask for the entries of the company for [requests without a person](docs/memory.md#requests-without-a-person) (`on` or `off`), and the modules that may not (names separated by commas, or `none`); counts at the next request | `on`, `none` |
| `chat.default_mcp_servers` | The MCP servers every new chat starts with: a comma-separated list of servers the rendered `librechat.yaml` defines (`settings show --json` lists them with their data class), or `none`; each only for the models whose route may receive what the server returns | none |
| `work.web_search_default` | `on` or `off`: whether web search is on in a new conversation of the workplace; `off` keeps it off, with `on` the workplace administrator's choice for the server decides ([docs/web-search.md](docs/web-search.md)) | follows the security profile: `standard` on, `kritis` off |

`chat.default_tools` and `chat.default_mcp_servers` are kept in `overlay/platform/chat.yaml` and
are not part of the catalog: the next `start` renders them into `ai/librechat/librechat.yaml` and recreates LibreChat, and new chats
start with the tools from then on (chats begun earlier keep theirs).

`approvals.four_eyes` is the only four-eyes setting of the platform; no module and no size
profile has one of its own. In security profile `kritis` (`PAPAIA_SECURITY_PROFILE`) it is always
`on`: `set approvals.four_eyes off` is refused (exit 1) and the refusal is audited, and
`set approvals.four_eyes on` rewrites an `off` stored before the profile changed (the remedy
`doctor approvals` names). Any profile other than `standard`, `kritis` or empty (for example
`Kritis`) stops `settings`, the catalog render and `doctor approvals` instead of reading as
`standard`. papaia-audit follows it too (the resolution of pseudonyms, the deletion lock,
the recertification of one's own row of the permission report, information and erasure of
a person without an account); there the setting at the time of the decision counts.
Every approval of the host follows it: write pairings (`papaia-ctl pairing approve`), chat
opt-ins of add-ons (`addon chat allow`), data class ceilings (`catalog ceiling approve`) and
service accounts at the Paperless gate (`paperless-gate approve`). While it is `off` the person
who asked approves alone, whatever data class is concerned, and the audit row carries
`selbstfreigabe`; such a self-approval counts only while the setting stays `off` and waits for
a second person again once it is `on` ([ADR 0047](docs/adr/0047-let-approvals-four-eyes-decide-every-host-approval.md)).

Every value is checked before anything is written (lengths, no control characters, mail and phone
format, raster images only, since an SVG served from a module's origin could carry script).
Setting the value already in effect changes nothing. Each change is one `papaia.audit/1` row of
the host account: `config_changed` naming the key (never the value), and for
`approvals.four_eyes` the event `four_eyes_changed` with the old and the new value. The catalog
is rendered right after the change; without a catalog yet (no `OIDC_ISSUER`) the value is stored
and published by the first render. Two changes at once wait for each other
(`overlay/platform/.settings.lock`), so none is lost. `unset` returns a key to its default; `unset contact` removes
the whole contact point. Exit codes: 0 done or unchanged, 1 refused, 2 invalid key or value, 3
stored but the catalog could not be rendered. [`doctor`](#doctor) reports both settings
(`approvals`, `contact_point`).

### `pairing`

```bash
tools/papaia-ctl pairing list    [--json] [--config-dir=PATH]
tools/papaia-ctl pairing confirm --approve-pairings=SHA256 [--config-dir=PATH]
tools/papaia-ctl pairing approve --client=NAME --audience=NAME [--effects=rwdx] [--config-dir=PATH]
tools/papaia-ctl pairing revoke  --client=NAME --audience=NAME [--config-dir=PATH]
```

Exchange rights: which module client may exchange a person's token for which audience,
with which effects (`r` read, `w` write, `d` delete, `x` module interface). `list` shows
the pairings of the signed bill of materials, whether each reads or writes, its state and
the sha256 of the list. `confirm` is the confirmation step of `setup`: it confirms the read
pairings of exactly the list with that digest; while `approvals.four_eyes` is `off` it also
approves each write pairing of the list as the confirming host account (`selbstfreigabe`);
while it is `on` it records them as waiting for approval with the command the second person
runs. `approve` confirms a pairing; one that writes or deletes is confirmed only when a
second person approves it — another host account than the one that asked for it (as root,
the login that called `sudo`) — or, while `approvals.four_eyes` is `off`, by the person who
asked ([ADR 0042](docs/adr/0042-let-the-requester-approve-a-write-pairing-where-four-eyes-is-off.md), [ADR 0047](docs/adr/0047-let-approvals-four-eyes-decide-every-host-approval.md)).
Otherwise the same person is refused. `approve` with fewer effects than a recorded pairing
holds narrows it without a revocation (`--effects=r` for a request of `rwdx`); more or
other effects need `revoke` first. `revoke` removes a pairing. None
of them takes `-y`. Each decision and each refusal is a `papaia.audit/1` row with the host
account and the time; a decision takes effect with the next realm sync (`start` runs it).
A confirmed pairing of Mein Bereich (`papaia-me`) or the workplace (`papaia-work`) with the
audience of an active add-on also puts `me-web` or `papaia-work-bff` on the add-on's network
(its front network for Paperless), and a revoked one takes it off: `start`,
`keycloak-role-sync` and `realm sync` write the add-on's core override again and recreate
the running service when its networks changed (Seam 1 in
[`docs/architecture.md`](docs/architecture.md#seam-1--network-core-attaches-to-app)).
Details: "Pairing approval" in [`docs/architecture.md`](docs/architecture.md).

**The second person.** `security/pairings.yaml` belongs to the account that owns the
configuration directory (it ran `setup`), so the second host account approves through
`sudo`:

```bash
# as the second host account:
sudo tools/papaia-ctl pairing approve --client=NAME --audience=NAME [--config-dir=PATH]
```

Give that account a sudoers rule for exactly this checkout's `tools/papaia-ctl`, for
example `approver ALL=(root) /srv/papaia/tools/papaia-ctl` (the absolute path of your
checkout). As root, the `pairing` commands also trust `pairings.yaml` and `security/` when
they belong to the owner of the configuration directory; that directory must be a real
directory (not a symbolic link) that group and others cannot write. A file or folder of a
third account, one that group or others can write, and a symbolic link are refused. Root
reads and writes only through the opened directories, never through a link, and hands every
file and folder it writes (the new `pairings.yaml`, the lock file, the audit outbox) to the
owner of the configuration directory with mode `0600` (folders `0700`), so nothing below it
belongs to root and the owner's next `start` reads the file. The audit row of the approval
names the second account (`host:<login that called sudo>`).

What the second approval guarantees, and what it does not: it is an organisational control
with audit evidence, the `pairing.approve` row of the second account. It is not a barrier
against the account that owns the configuration directory: that account holds the identity
provider's admin credentials (`$PAPAIA_CONFIG_DIR/infra/keycloak/.env`) and can edit
`pairings.yaml` by hand, so it can grant an exchange right without a second person. Keep that account to the people
who run the installation.

### `service-grant`

```bash
tools/papaia-ctl service-grant list    [--json] [--config-dir=PATH]
tools/papaia-ctl service-grant approve --account=NAME --audience=NAME [--effects=rwdx] [--accept-grant=SHA256] [--config-dir=PATH]
tools/papaia-ctl service-grant revoke  --account=NAME --audience=NAME [--config-dir=PATH]
```

Lets a registered service account reach an audience another module serves for services
(`identity` lists `service`; not `mcp-paperless`, whose accounts `paperless-gate` admits),
with stated effects ([ADR 0060](docs/adr/0060-let-the-operator-grant-a-service-account-an-audience-another-module-serves.md)):
for example the service account of an installed add-on that uses the connection registry
(`papaia-connect`), or a module's account that calls an installed add-on. `approve` shows
the account, the audience, the module that serves it and the effects the server declares,
with a hash. Nothing is recorded until you confirm that hash, on a terminal or with
`--accept-grant=<hash>`; without either the command stops with exit code 4. Note that a grant
of `papaia-connect`, also with `r` alone, makes the account a client of the registry, which
hands it stored credentials of that service. A grant with `w`
or `d` is confirmed like a write pairing: by a second host account, or, while
`approvals.four_eyes` is `off`, by the one that asked. `revoke` revokes a grant (the row stays as
`revoked`, and an add-on asking for it again does not bring it back; only `approve` does); the
next realm sync (`start` runs it) takes the scope from the account's client and the account
from the server's allow list, and writes the registry's override again. A token the account
holds stays valid for up to 240 s; run as root, a command leaves the catalog to the next
`start`, which makes everything effective now. The control plane (`papaia-manager-api`) is
never granted. An add-on whose service
account names a foreign audience in its manifest shows the request with its names at
`addon install`, `upgrade` and `rollback`; confirming the names (`--accept-names`) records
the grant. Every decision and refusal is a `papaia.audit/1` row. `security/service-grants.yaml`
follows the rules of `pairings.yaml`, including the second host account's `sudo` run (see
"The second person" under `pairing`). No file grants nothing.

### `paperless-gate`

```bash
tools/papaia-ctl paperless-gate list    [--json] [--config-dir=PATH]
tools/papaia-ctl paperless-gate approve --account=svc-<module>-<purpose> [--effects=read] [--config-dir=PATH]
tools/papaia-ctl paperless-gate revoke  --account=svc-<module>-<purpose> [--config-dir=PATH]
```

Admits a module's service account to the Paperless gate. A service account declared with
the audience `mcp-paperless` is not admitted by its declaration: the archive holds
professional secrets, and an identity without a signed-in person reaches it only after an
explicit decision. The normal case for runs without a person stays a person's delegation.
While `approvals.four_eyes` is on (always in security profile `kritis`), `approve` run by a
first host account records the admission as requested; the same command run by a second
host account (as root, the login that called `sudo`) approves it, and the host account that
requested it is refused. While it is off (the default) the first `approve` admits the
account at once, audited as `selbstfreigabe`; the realm sync lists such an admission only
while the setting stays off (ADR 0047). The only effect is `read`; `write` and `delete` are
refused until the approval of destructive operations exists. `revoke` removes an admission,
whatever its state; `list` shows them. None of them takes `-y`. Each decision, and a refused
approval by the requester, is a `papaia.audit/1` row (event `approval_changed`) with the host
account and the time.

The next realm sync (`start` runs it) lists the approved accounts that an active module
declares with `mcp-paperless` in `security/paperless-gate/services.json`, beside the gate's
name list of persons, and takes a revoked one off. `papaia-ctl realm sync --check` reports a
stale list. The gate admits an account only once the Paperless add-on reads this file; until
then nothing changes for persons or services. The second person approves through `sudo` as
for [`pairing`](#pairing). With an external identity provider the core creates no service
accounts and writes no such list. Details: "Service accounts at the Paperless gate" in
[`docs/architecture.md`](docs/architecture.md).

### `librechat clear-history`

```bash
tools/papaia-ctl librechat clear-history <email> [--before=YYYY-MM-DD] [--dry-run] [-y] \
                                         [--config-dir=PATH]
```

Removes one LibreChat user's history before an account is used again: a training or test
account, or the account of someone who left. It removes the user's conversations with their
sub-threads, their messages, their shared links and the tool call records of those
conversations, and the user's files (records and stored files). Without `--before` that is
every file of the user, including files in "My files" that were never attached to a chat;
with `--before`, only the files of the conversations that go. The account, its sign-in, its
MCP connections, its agents and prompts, its avatar, the files an agent uses, and everything
the stack provisions stay.

Two kinds of data also stay, and matter on a shared or training account:

- **Memories.** When memory extraction is switched on in an overlay, the user's memory
  entries stay and the next person on the account sees them. Remove them in LibreChat's
  memory settings before the account is handed on.
- **Agent checkpoints** of runs paused for a tool approval or a question to the user. LibreChat
  removes them together with its run queue, which this command cannot reach from outside the
  server process. They expire after 24 hours on their own.

The counts list sub-threads under conversations (`4 (including 2 sub-threads)`), so they can be
higher than the number of chats the user sees.

| Flag | Default | Purpose |
|---|---|---|
| `<email>` | _(required)_ | E-mail address of the LibreChat user. An unknown address is an error |
| `--before=YYYY-MM-DD` | _(everything)_ | Only conversations last updated before that day (00:00 UTC), with their sub-threads, messages, files and shared links. A sub-thread goes with its conversation, never on its own date. An empty value is an error |
| `--dry-run` | off | Print what would be removed, per kind, and change nothing |
| `-y` / `--yes` | _(prompt)_ | Skip the confirmation. Without a terminal, `-y` is required |
| `--config-dir=PATH` | `../papaia-config` | Config directory location |

Without `-y` the counts are shown first and the deletion waits for a `y`. **The deletion
cannot be undone** except by restoring a backup; `restore --only=module:librechat` brings back the data of every LibreChat user, not of one.

The command needs the running stack: it runs inside the LibreChat container, through
LibreChat's own data and file-storage code, so it follows LibreChat's layout across
releases. Run it while the user is not chatting; a reply that is still being written can
leave a message behind. In a distributed installation, run it on the node that runs
LibreChat. Exit status 0 on success, 1 when the user is unknown, LibreChat is not running,
or a file could not be removed from storage (its record is kept and named), 2 for wrong
arguments (also an address or a date that is not one), 3 when the confirmation is declined.

### `work clear-history`

```bash
tools/papaia-ctl work clear-history <email> [--before=YYYY-MM-DD] [--dry-run] [-y] \
                                    [--config-dir=PATH]
```

Removes one person's conversations in the workplace (profile `work`) before an account is used
again, the counterpart of [`librechat clear-history`](#librechat-clear-history). It removes the
conversations, also those beside a mailbox, with their messages, files, tool calls and results.
The account, its sign-in, settings and notes, connections, mail accounts and **analyses** stay:
on a shared or training account, delete the analyses in the workplace ("Meine Daten") before the
account is handed on.

The command asks the bundled Keycloak for the account of the address and hands its id to the
workplace, which deletes through its own command in the running `papaia-work-bff` container. It
needs papaia-work 0.6.0 or later and a running workplace. It does not work with an external
identity provider, nor in a distributed installation whose Keycloak runs on another node than
the controller. A conversation whose answer is being written is kept and counted; run the
command again for it. The deletion goes in small steps, so the workplace stays usable; if it
is interrupted, run it again. It leaves audit rows of the workplace and one of `papaia-ctl`
with the counts, without the address or content.

| Flag | Default | Purpose |
|---|---|---|
| `<email>` | _(required)_ | E-mail address of the account. An unknown address is an error |
| `--before=YYYY-MM-DD` | _(everything)_ | Only conversations without activity since that day (00:00 UTC). An empty value is an error |
| `--dry-run` | off | Print what would be removed, per kind, and change nothing |
| `-y` / `--yes` | _(prompt)_ | Skip the confirmation. Without a terminal, `-y` is required |
| `--config-dir=PATH` | `../papaia-config` | Config directory location |

Without `-y` the counts are shown first and the deletion waits for a `y`. **The deletion cannot
be undone** except by restoring a backup, which brings back the data of every account. Where the
workplace keeps its [erasure journal](docs/lifecycle.md#the-journal-of-the-workplace), such a
restore applies the clearing again; elsewhere it brings back what was cleared. Exit status 0 on success, 1 when the address is unknown, the workplace is not running
or a step failed, 2 for wrong arguments (also an address or a date that is not one), 3 when
the confirmation is declined.

### `secrets rotate`

```bash
tools/papaia-ctl secrets rotate paperless-gate/proxy [--config-dir=PATH]
tools/papaia-ctl secrets rotate connect/credentials [--config-dir=PATH]
```

`paperless-gate/proxy` replaces the proxy's own secret for the Paperless gate and reloads the running proxy, which
then sends the new value. The Paperless gate reads it when the add-on starts again
(`papaia-ctl addon start paperless`); until then requests through the proxy to Paperless are
refused. The secret is never printed. Each rotation writes one journal row (target
and event, not the value) to `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`. See
[Paperless behind the proxy](#paperless-behind-the-proxy).

`connect/credentials` replaces the master key of the connection registry (profile
`connect`): it runs `rotate-keys` in the running registry, which makes a new key active,
seals every stored credential again and removes the keys nothing needs any more. Only the
registry's summary (a count) is printed; no key, key id or credential leaves the container.
It needs the profile on and the registry running (exit status 2 otherwise) and writes one
`papaia.audit/1` row with the outcome, also when the registry refuses. Any other target is
refused with exit status 2.

### `addon`

```bash
tools/papaia-ctl addon install   <name> --path=PATH [--version=VER] [--node=NAME] [--force] \
  [--insecure-images] [--accept-unlisted-images] [--config-dir=PATH]
tools/papaia-ctl addon start     <name> [--force] [--insecure-images] [--config-dir=PATH]
tools/papaia-ctl addon upgrade   <name> --path=DIR [--dry-run [--json]] [--no-backup] \
  [--no-restart] [--answers-file=FILE] [--force] [--insecure-images | --accept-unlisted-images] \
  [-y] [--config-dir=PATH]
tools/papaia-ctl addon rollback  <name> [--restore-data [--identity=FILE|-]] [--no-restart] [--force] \
  [--insecure-images] [-y] [--config-dir=PATH]
tools/papaia-ctl addon list      [--json] [--config-dir=PATH]
tools/papaia-ctl addon stop      <name> [--clean-up] [--config-dir=PATH]
tools/papaia-ctl addon remove    <name> [--force] [--config-dir=PATH]
tools/papaia-ctl addon uninstall <name> [--purge-data] [--delete-roles] [--force] [--config-dir=PATH]
tools/papaia-ctl addon forget    <name> [-y] [--config-dir=PATH]
tools/papaia-ctl addon run       <name> [<action>] [--json] [--config-dir=PATH]
tools/papaia-ctl addon check     [--target-core=PATH] [--target-version=VER] \
  [--target-addon-api=N] [--target-min-addon-api=N] [--json] [--force] [--config-dir=PATH]
tools/papaia-ctl addon components [<name>] [--json] [--config-dir=PATH]
tools/papaia-ctl addon chat allow  <name> [--approve=AUDIENCE] [--config-dir=PATH]
tools/papaia-ctl addon chat revoke <name> [--config-dir=PATH]
tools/papaia-ctl addon chat list   [--json] [--config-dir=PATH]
tools/papaia-ctl addon members allow  <name> [--approve=ACCOUNT] [--config-dir=PATH]
tools/papaia-ctl addon members revoke <name> [--config-dir=PATH]
tools/papaia-ctl addon members list   [--json] [--config-dir=PATH]
```

| Command | Effect |
|---|---|
| `install` | Registers the add-on in `deployment.yaml` as `active`, seeds `addons/<name>/.env` in the config directory, generates the network override, re-renders, and prints an identity-provider checklist. `--path` is required the first time. At a terminal it asks for the values marked `CHANGE_ME`; an answer that is empty or does not fit the `type` or `pattern` of its `env_prompts` entry is asked again, unless Enter takes a default or the entry is `optional: true`, and Ctrl-D leaves a value open. Values still open, also without a terminal, are named at the end instead of the message that the install is complete (exit 0); `start` refuses until they are set. Before anything is registered, the add-on's images are checked against the signed bill of materials; an add-on outside it needs `--accept-unlisted-images` (see [Image pinning and signatures](#image-pinning-and-signatures)). An add-on with a name of the suite is refused unless it holds exactly the files of a release; for a module no bill of materials lists, `--accept-unlisted-images` shows what the name brings and confirms its files ([architecture](docs/architecture.md), "Names of the suite"). Aborts if the add-on is incompatible with the current core; `--force` demotes INCOMPATIBLE to a warning and proceeds. Refused, whatever `--force` says, when the add-on would put a second server under an address the installation already has (see [Module selection](#module-selection)), and `paperless` only with its gate. A `--path` that re-points an installed add-on is refused, like `upgrade`, when the version there no longer meets a range another active add-on requires of it. |
| `start` | Copies the add-on's `.env` into place, re-renders, checks the add-on's images (digest and signature) and runs `docker compose up -d` for the add-on. Re-checks compatibility before starting; `--force` to override. Refused (exit 2) while a key of the add-on's `.env` still holds a value that begins with `CHANGE_ME` or `REPLACE_WITH_` once the start has filled what it fills itself (generated secrets, secrets of managed clients, the model key); the message names the keys and the file to set them in, and a key the manifest marks `optional: true` under `env_prompts` does not count. `papaia-ctl start` leaves such an add-on out and starts the core and the other add-ons. A second server under an existing address is refused here too, not forcible. `--insecure-images` skips the image check for this one command. On a single host with the core running, it then connects the add-on to the core without a `papaia-ctl start`: the running core services the add-on attaches (such as `papaia-work-bff` or the proxy of its host names, and the services of confirmed pairings with its audiences, such as `me-web`) are recreated on its networks after the same image check `start` runs (a core service whose profile is off stays off), `npm-provision` creates its proxy hosts, and `keycloak-role-sync` with the realm sync gives the realm its clients, `aud-*` scopes and exchange policies, so a confirmed pairing takes effect. A step that fails is reported, not fatal: the add-on keeps running, and the message names the command that completes it. With the core down, or in a distributed installation, the next `papaia-ctl start` does this. |
| `install --node=NAME` | Distributed installations only: the node the add-on runs on. Without it, the add-on goes to the node of the core services it attaches to. An add-on whose `networks.attach` names services on two nodes is **not placeable** and is refused whatever `--force` says: its network exists on one node only. On a remote node the add-on travels in the node's bundle, and `start`, `stop` and `start --addons` run it there. |
| `upgrade` | Moves an installed add-on to another version of itself, kept in a directory of its own (`--path`). Nothing in the registered directory is touched: the registration is repointed and the old one is kept as `previous` ([ADR 0008](docs/adr/0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md)). Refused when the new version no longer meets a range another active add-on requires of it (`requires.addons`); `--force` proceeds with a warning. A `paperless` version without its gate is refused, not forcible (see [Module selection](#module-selection)). The images of the new version are checked before its containers are recreated; `--insecure-images` skips that check for this one command. Recreated containers are connected to the running core as after `start`. See [Upgrading an add-on](#upgrading-an-add-on). |
| `rollback` | One step back: repoints the add-on at the version it had before the last upgrade and forgets `previous`. The add-on's data is left alone unless `--restore-data` restores the restore point the upgrade took; `--identity=FILE` (or `--identity=-` for standard input, with `-y`) passes the key of a backup recipient, as for [`restore`](#restore), and it is checked before anything changes. Refused, like `upgrade`, when the older version does not meet a range another active add-on requires of it, and for a `paperless` version without its gate. The images of the older version are checked before its containers are recreated; `--insecure-images` skips that check for this one command. Recreated containers are connected to the running core as after `start`. |
| `list` | Read-only. Every registered add-on with its path, version (from the manifest), bundled components, the compatibility verdict `check` would give, and the `previous` version a rollback would go back to. `--json` prints `{"schema_version": 1, "core": {...}, "addons": [...]}`, described by [`tools/schemas/addon-list.schema.json`](tools/schemas/addon-list.schema.json). |
| `stop` | Stops the add-on's containers. `--clean-up` removes them; volumes are kept. |
| `remove` | Deactivates the add-on (`active: false`) and drops its integration fragments from the render. The config bundle and its secrets are **kept**, so `install` can reactivate it later. Refused while another active add-on lists it under `requires.addons`; `--force` proceeds with a warning. |
| `run` | Runs a maintenance action the add-on declares under `actions:` — `docker compose run --rm <service> <args>` in the add-on's project, with the files and env of `addon start` — and exits with the action's code. Only declared actions with their fixed arguments run; without an action, lists the declared ones (`--json` for tools). The restore steps `erasure-replay` and `post-restore` are neither listed nor run here: only [`restore`](#restore) runs them. Single host only. |
| `uninstall` | Removes the add-on's containers and networks, its override files and its entry in `deployment.yaml`, and revokes its model key if it has one. A network that a core service (the proxy, a service a pairing reaches, `papaia-egress`) still joined survives the add-on's own `down`; the uninstall then detaches the core containers from every network that carries the add-on's Compose project and removes it, so `PAPAIA_SUBNET_POOL` does not refuse the next `start` for it. The core containers keep running. A network that a container of another project still uses (another add-on's, for one) is kept and named, with the command that removes it; the uninstall does not fail for it. A distributed installation is not touched by this step. Its config bundle (`addons/<name>/` in the config directory) stays with every generated secret, so a later `install` meets the kept volumes with the secrets they were created with; only the revoked model key leaves it, and the next `addon start` makes a new one. Its proxy hosts and its clients in the realm go right after, through `npm-provision` and `keycloak-role-sync` (or at the next `start` when the stack is down); its service accounts and `aud-*` scopes go with them, since no installed module declares them any more. `--purge-data` (formerly `--clean-up`) also removes its volumes and its config bundle (see [Deleting the data of an add-on](#deleting-the-data-of-an-add-on)), and first runs the clean-up action the add-on marks with `on_uninstall: true` under `actions:` (for data it wrote outside its own volumes, such as records in other add-ons); without it the volumes and the config bundle stay and a later `install` uses them again. The clean-up action also runs for an add-on that `remove` deactivated, with the add-on's generated overrides, such as its `join_addons` networks, as if it were active. A failing clean-up action stops the uninstall before anything is removed (exit 3), so it can be fixed and retried. Like `run`, the clean-up action needs a single host: a distributed installation refuses to uninstall an add-on that declares one (exit 2). Refused, before anything is taken down, while another active add-on requires it; `--force` proceeds past each of these with a warning. An add-on that uses it optionally does not refuse it and is named. What the add-on contributed to the running LibreChat is removed from it right away (see below). The module name stays held and the realm roles of the add-on are deleted only after a confirmation (see [Names of an uninstalled add-on](#names-of-an-uninstalled-add-on)). |
| `forget` | Releases the name an uninstalled add-on still holds, once the realm holds nothing of it, and removes its settings (see [Names of an uninstalled add-on](#names-of-an-uninstalled-add-on)). Asks first; without a terminal it needs `-y`. |
| `components` | Read-only. Lists the software each registered add-on bundles, from the `components` of its manifest: name, version, role (`primary` or `sidecar`) and the image variable that carries it. An add-on's own version counts changes to the bundle, this says what runs inside it. A tag the add-on's `.env` pins instead of the catalog's is shown as overridden, and a floating tag (`postgres:18`) is marked. `<name>` narrows the list to one add-on, `--json` prints `{"schema_version": 1, "addons": [...]}`. `install` prints the same list for the add-on it just registered. An add-on whose manifest declares no components is listed without any. |
| `check` | Evaluates all active add-ons against the current core for compatibility and prints a status table (OK / INCOMPATIBLE / UNKNOWN). Exit 0 when all add-ons are compatible, exit 2 if any are INCOMPATIBLE. `--target-core=PATH` checks against a different core checkout for a dry-run before an upgrade. When the core ships the suite matrix `compat/suite.yaml`, every add-on it names must have a version of the core's suite or the suite before it (axis `matrix`, see [`docs/compatibility.md`](docs/compatibility.md)). `--json` prints machine-readable output. `--force` demotes INCOMPATIBLE to a warning (exit 0). An add-on built against a newer contract generation than the target serves is reported with every missing generation and its meaning, for example `missing generations 4, 5, 6, 7, 8, 9, 10, 11, 12; 12: add-on ingress integration.nginx (ADR 0023)`; see the generation table in [`ADDON_API`](ADDON_API). |

#### Deleting the data of an add-on

`addon uninstall <name> --purge-data` deletes every volume the add-on's Compose files declare, by
its real name. A restore before 1.16.0 created volumes without the labels of Compose; they go as
well. A volume of an earlier version of the add-on, which its files no longer declare, goes only
when it has the label of a Compose project that is this add-on's alone. Never deleted: a volume
declared `external: true`, one that the core or another installed add-on also names, one whose
label names another Compose project, and one without a label whose name does not say whose it is.

A volume that stays, for one of these reasons or because a container still uses it, is named with
the reason: its data is still there. The command then exits 3 and the add-on stays installed,
without its containers and its other volumes, which are deleted by then.
When a container still uses it, stop that container and run the command again; its clean-up
action runs again too, and `--force` goes on when that fails without the data. When it is
somebody else's as well, finish with `addon uninstall <name>` without `--purge-data`: it leaves
the named volumes, and the config bundle of the add-on. An `external: true`
volume is not named. A volume that no Compose file declares and that only looks like the
add-on's, by its name or by a project several add-ons shared, is named, but does not stop the
command. In a distributed installation the volumes stay on the node of the add-on, and the
command says so.

A folder in the config bundle that a container wrote as root, such as `addons/<name>/keys` of an
add-on with `client_keys`, is deleted through a short-lived container. When that cannot work, the
command names the folder and the `sudo chown` that hands it over, and exits 3 before anything is
removed.

Up to 1.15.0 the command could report success and leave such volumes. To look for them:

```bash
docker volume ls --format '{{.Name}}\t{{.Label "com.docker.compose.project"}}' | grep '^<project>_'
```

`<project>` is the add-on's name, for one installed long ago the name of its directory; the core's
is `COMPOSE_PROJECT_NAME`. Flow's `<core project>-papaia-flow-federation` has a name of its own. The
second column is empty for a volume a restore created. Compare the list with `addon list` before
you delete anything: the volumes of installed add-ons look the same.

#### Names of an uninstalled add-on

`addon uninstall` keeps the module name held for the source the add-on was installed from
([ADR 0049](docs/adr/0049-confirm-and-record-the-names-an-add-on-brings-outside-the-platform-register.md)).

The clients and service accounts of the add-on leave the realm, with or without a terminal:
those the realm sync manages and those the core imported from export files of the add-on
(`integration.keycloak.client_secrets`). An imported client is deleted only when its name is
the module's own (`<name>`, `mcp-<name>`, also with a suffix, or given to the module by the
naming register), it is no client of the platform and no other installed add-on brings or
serves it. Any other one stays and is named, as is a client that was imported by hand.

The realm roles are listed before anything is removed, with the users and groups that hold
them. Deleting a role removes every assignment and cannot be undone, so it asks; without a
terminal the roles stay unless `--delete-roles` is given. A role is deleted only when the
core created it for this module, no other installed add-on, switched off ones included, or
core profile declares or refers to it (`visible_for_roles` included) and no pairing between
others names it. When such a manifest or `security/pairings.yaml` cannot be read, no role is
deleted. Roles without the mark of the core are never deleted.

What stays or cannot be removed is recorded. When Keycloak cannot be reached, `papaia-ctl
addon uninstall <name>` removes the clients later, and with `--delete-roles` also the roles,
for an add-on that is already uninstalled. With an external identity provider the core
deletes nothing there and names what to remove.

`papaia-ctl addon forget <name>` releases the name. It refuses while the add-on is installed
or the realm still holds roles or clients of it. That includes a role of the add-on that is
kept because something names it or that was made by hand, unless another installed add-on
declares it, and a client without a mark of the core that carries its name (`<name>`,
`mcp-<name>`, with or without a suffix): remove what names the role, or delete the role or
client in Keycloak first. It then removes `addons/<name>/` with every generated secret, the
allow-lists of its audiences and the keys of its service accounts. A folder in there that a
container wrote as root is deleted as by `addon uninstall --purge-data`; when that cannot work, the
command exits 3 before anything is changed and names the `sudo chown` to run first.
Volumes that were kept cannot be used with newly generated secrets.

For an add-on with a service account of its own `forget` also has papaia-connect remove what
it holds for the service: the accounts of its service accounts with their credentials, its
bindings to accounts of persons and groups and its mandates. The next holder of the name
starts without them. It first shows what would go (counts and account ids, never a value),
removes after the confirmation and releases the name only when papaia-connect reports that
nothing is left. The removal is a `service-removed` entry in the journal of papaia-connect
and rows in the audit trail of both. While that cannot be done the name stays held, nothing
else is removed and the message names the next step:

- the registry is not running, or runs a release before 0.3.0: `papaia-ctl start`, on the
  host that runs it;
- the profile `connect` is off and its database volume is still there: switch it on first
  (`papaia-ctl setup --connect`, `papaia-ctl start`). Where it never ran, there is nothing
  to remove;
- a client of the service is still in `CONNECT_SERVICE_CLIENTS` or
  `CONNECT_DELEGATE_CLIENTS`: take it out and run `papaia-ctl start`.

After an interruption, run `forget` again: it finishes what is left. Meanwhile the same
add-on can be installed again under the name, unless it has names of its own and came from a
local directory; another add-on needs another name.

Uninstall also drops what was confirmed for the add-on. The same catalog may install it
again, with a new confirmation. An add-on with names of its own from a local directory is
refused until `addon forget` releases its name, which also removes its settings. A client that
a held name may have left behind stays its own: no other add-on may export it
([add-on names](docs/addon-names.md)).

A restore of the configuration keeps the names held since the restore point and the highest
accepted catalog serials. A name released after that point is held again, because the realm
of the restore point comes back with it.

#### Tool servers outside the suite in the chat

The chat reaches the tool server of a module of the suite directly. An add-on outside the
suite (`trust: addon` in the platform catalog) reaches it only through the core chat relay
`papaia-chat-relay`, and only after the operator allowed it
([ADR 0029](docs/adr/0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md),
[`docs/chat-relay.md`](docs/chat-relay.md)). It never receives the chat's token.

- `addon chat allow <name>` shows the add-on, its audience, its tools with their effects and
  the highest data class they return, and asks. Without a terminal, `--approve=<audience>`
  names the audience that was shown; `-y` is refused. Allowed only for an installed add-on
  outside the suite with an app network and one tool server for persons (`kind: mcp`,
  identity `person`) with at least one tool; refused for a module of the suite, an unknown name, an add-on that attaches
  `librechat` to one of its networks and an audience that exchanges tokens itself.
- While `approvals.four_eyes` is on (always in security profile `kritis`) every opt-in waits
  for a second host account, who runs the same command; the same account is refused. While
  it is off (the default) the opt-in takes effect at once; one with a tool that writes, sends
  or deletes is audited as `selbstfreigabe` and waits for a second host account again once
  the setting is on (ADR 0047).
- A confirmed opt-in of a running add-on puts it on the relay's list
  (`$PAPAIA_CONFIG_DIR/chat-relay/servers.json`) and gives the chat an entry named after its
  audience that points to the relay, and the relay alone joins the add-on's app network
  (a generated override). The add-on's audience is never mapped onto the chat's token, and
  the catalog entry keeps `trust: addon`. `papaia-ctl start` grants the relay the
  add-on's scope and lets LibreChat read the entry.
- `addon chat revoke <name>`, `addon uninstall` and `addon stop` take the add-on off the
  relay's list at once; the chat entry and the relay's scope go at the next `start`.
  `addon chat list` shows each opt-in with its state and, for one that is not served, why.
- Every decision and every refusal is one `papaia.audit/1` row (`chat_relay.allow`,
  `chat_relay.approve`, `chat_relay.revoke`) with the host account, the add-on and the data
  class; each write of the relay's list is one row `chat_relay.list_write`. `pairing approve`
  and `pairing revoke` refuse the relay: the opt-in has this one path.

#### Module selection

Modules are chosen freely; the core only refuses what cannot work next to the rest.

- **No two servers under one address.** `addon install` and `addon start` check the
  installation as it would be afterwards: a catalog `id` another module or core profile
  declares, an `audience` another service serves, or a Compose service or container name the
  core (its active profiles) or another active add-on already uses ends the command with exit
  2 and the conflict named, for example `service name 'qdrant' is used by the core and
  qdrant` for a Qdrant add-on next to the profile `rag`. Nothing is written; `--force` does
  not lift it. The check runs also before the installation has a catalog. To use the Qdrant
  add-on instead, run `papaia-ctl setup --no-rag` and `papaia-ctl start` first: the volumes of
  the built-in search and their data stay, and the add-on does not take them over.
- **An add-on serves only audiences of its own.** An `exposes` entry whose `audience` the
  naming register gives the core (`papaia-prefs`, `papaia-audit`, `papaia-people`, ...)
  or another module (for example `flow` of papaia-flow) ends `addon install` and `addon
  start` with exit 2 and stops the catalog render, for example `claim: audience
  'papaia-prefs' belongs to the core (papaia-me), not to claim`; no core service joins an
  add-on network for a pairing with such an audience. The audience of a tool server belongs
  to the add-ons that ship it, installed or not: `mcp-paperless` to `paperless` and
  `paperless-connect`, `mcp-qdrant` to `qdrant` and `qdrant-connect`, `mcp-qdrant-ingest` to
  `qdrant-ingest`, `mcp-espocrm` to `espocrm`. `mcp-mssql`, `mcp-wiki` and audiences outside
  the register have no fixed add-on; there the first one installed keeps the audience, and a
  second one that serves it is refused.
- **A tile without an address is left out, not refused.** A `ui` entry whose host key
  (`<HOST_KEY>_HOST`) has no https address in the add-on's `.env` or the root `.env`, and
  that the core does not name itself (`integration.nginx` list form), takes the add-on's
  own https public URL `<NAME>_PUBLIC_URL` from its `.env` (Paperless:
  `PAPERLESS_PUBLIC_URL`). Without one the entry stays out of the module switcher with a
  warning naming the key to set; `start` and the add-on commands go on.
- **Soft dependencies.** An entry of `requires.addons` names an add-on by `name` (or `id`)
  and may carry `optional: true`: the add-on runs without it and only loses what the other
  one adds (Studio declares `{id: papaia-data, optional: true}` for the handover to Data).
  A missing optional add-on is a notice, not a refusal; installed, its version range is
  checked like any other. Unknown fields in an entry are refused.
- **Order.** `start --addons` and `upgrade` bring add-ons up after the add-ons they require,
  optional ones included: Data before Studio.
- **Paperless only with its gate.** Paperless takes the person from a request header, so
  `addon install paperless`, `addon upgrade paperless` and `addon rollback paperless` are
  refused, whatever `--force` says, unless the version they would put in place has the
  service `paperless-gate` in Paperless' network namespace (`network_mode:
  service:paperless`) in its compose file. When the checkout carries a signed bill of
  materials, they are also refused unless that bill of materials lists the gate as
  `component: paperless-gate`, the same rule by which `setup` offers Paperless (see
  "Modules offered" under [`setup`](#setup)).
- **Uninstall.** What lives outside the configuration directory (the add-on's proxy hosts
  and realm clients) is recorded in `security/uninstalled-modules.json` (names and host
  names only, mode 0600) and removed by the step that owns it; each removal leaves one audit
  row. Installing the add-on again drops the record.

**`addon check` flags**

| Flag | Purpose |
|---|---|
| `--target-core=PATH` | Check against a different core checkout instead of the current one (pre-upgrade dry-run). |
| `--target-version=VER` | Override the core version used for the check. |
| `--target-addon-api=N` | Override the `current` bound of the ADDON_API window. |
| `--target-min-addon-api=N` | Override the `min` bound of the ADDON_API window. |
| `--json` | Print results as a JSON array (also on exit 2). |
| `--force` | Treat INCOMPATIBLE as a warning instead of a hard failure (exit 0). |

After `addon install`, `addon upgrade`, `addon rollback` or `addon remove`, run
`tools/papaia-ctl start` to apply the changed core configuration. `addon upgrade` and
`addon rollback` of a running add-on already do the part `addon start` does (networks, proxy
hosts and realm, see step 9 of [Upgrading an add-on](#upgrading-an-add-on)).

When `addon remove` or `addon uninstall` takes away an add-on that contributed LibreChat
agents or prompts, the command runs LibreChat's agent and prompt provisioning once in a
one-off container, so they disappear from the chat while LibreChat keeps running. When
LibreChat is not running, its next start removes them; in a distributed installation, or
when the one-off run fails, the command says to run `tools/papaia-ctl start`, which
recreates LibreChat with the new content. The provisioning scripts log what they cannot
do (lines starting with `[agents-init]` or `[prompts-init]`, for instance when MongoDB is
not reachable) but never fail the command, so look there when an agent is still listed.

#### Upgrading an add-on

The new version is a directory, as with `install`; resolving a catalogue and a commit to one stays
with the caller. Keep each version in a directory of its own with the same name
(`<snapshots>/<commit>/<name>`): Compose names the project after the directory, so a differently
named one is refused, and an upgrade never overwrites a directory, so the one a rollback goes back
to is still there.

```bash
tools/papaia-ctl addon upgrade paperless --path=/srv/snapshots/9f3c1a2b/paperless --dry-run
tools/papaia-ctl addon upgrade paperless --path=/srv/snapshots/9f3c1a2b/paperless \
  --answers-file=answers.env -y
```

The steps, in this order:

1. **Preconditions.** The add-on is registered and active, the manifest at `--path` has the same
   `name`, and the directory has the same name as the registered one. Otherwise exit 2.
2. **Compatibility gate** against the current core (`--force` demotes INCOMPATIBLE to a warning).
   Nothing is changed up to and including step 5: `deployment.yaml`, the configuration bundle
   and the containers stay as they were.
   An installed version with data in its own directory is refused here as well, and `--force` does
   not change that (see [below](#data-in-the-directory-of-a-version)).
3. **Plan.** New, removed and default-changed keys of `.env.example` (a new key is a generated
   secret, a value to ask for, a Keycloak client secret to copy in, or a literal), the images
   the add-on's `.env` names (see [below](#images-named-in-the-env-of-an-add-on)), the component
   delta, and what changed in the manifest (version, `requires.addon_api`, attached core services,
   new Keycloak clients). `--dry-run` prints it with the result of the image check of step 5
   and stops; `--dry-run --json` prints it for machines
   ([`tools/schemas/addon-upgrade.schema.json`](tools/schemas/addon-upgrade.schema.json), the
   image check under `images`, data in the version's directory under `data`, the images of the
   `.env` under `image_pins`), also when the
   gate, the image check or the data check refuses
   (`"blocked": true`, exit 2). A dry run writes no audit row: with `--insecure-images`, or
   when the real run would recreate nothing, it leaves the images unchecked
   (`"status": "not-checked"`).
4. **Values.** A new `CHANGE_ME` key whose `env_prompts` entry has no `default` (or a
   `default_from_core` the core can fill) needs a value, from a prompt or without a terminal from
   `--answers-file` (`KEY=VALUE` lines, only keys the plan asks about, mode 0600 recommended,
   never printed). A missing value exits 2.
5. **Images** of the new version against the bill of materials (see [Image pinning and signatures](#image-pinning-and-signatures)),
   when the upgrade recreates the containers (the add-on runs, no `--no-restart`): listed with
   the `.env` the upgrade will leave in place, as `addon install` lists them, the bundle's
   completed with the keys of the new `.env.example`, its images moved to the new version. A
   refusal exits 2 before the confirmation, the restore point or any write, with one audit row
   (`addon_upgrade`, `"outcome": "images-refused"`). An upgrade that recreates nothing leaves the
   check to the next `addon start`.
6. **Restore point**, unless `--no-backup`: `backup --only=addon:NAME`. Its id is remembered in
   `previous`. An add-on with no volumes or data directories gets none. Failing to take it exits 3
   before anything changed.
7. **Apply.** The new keys are added to `addons/<name>/.env` (existing values never change, except
   the images the installed version shipped), the registered `path` and `version` are updated, the
   old ones are kept as `previous`, the core configuration is re-rendered, and the bundle's `.env`
   is copied into the new directory. The switch is one audit row (`addon_upgrade`, `"outcome": "switched"`).
8. **Recreate.** If the add-on was running (and not `--no-restart`), its images are checked again
   with the bundle's `.env` and `docker compose up -d --remove-orphans` recreates it from the new
   directory. When that second check refuses, no container of the new version has started: the
   registration goes back to the old version, whose containers still run, and the command exits 3
   (`"outcome": "rolled-back"`). When `up` fails, containers of the new version may have started,
   so nothing is rolled back: the output names the rollback command (`"outcome":
   "recreate-failed"`), and a retry with the same `--path` keeps `previous` and its restore point.
   A completed upgrade ends with `"outcome": "completed"`. All rows of one run share a correlation
   id.
9. **Connect.** When the containers were recreated, the running core learns what the new version
   declares, as after `addon start`: on a single host `papaia-egress` follows the add-on's egress
   (it joins the egress network of a version that declares one under `egress`, and leaves the
   network of a version that does not; see [The single exit](docs/egress.md)), the core services
   the version attaches are recreated on its networks, `npm-provision` creates its proxy hosts, and `keycloak-role-sync` with the realm
   sync gives the realm its clients, roles, `aud-*` scopes and exchange policies and registers the
   public keys it declares under `client_keys`. A step that fails is a warning that names the
   command that completes it (`papaia-ctl start` for the egress step); the upgrade stays completed.
   With `--no-restart`, or when the add-on did not run, nothing of the core is touched and its next
   `addon start` does this; with the core down, or in a distributed installation, the next
   `papaia-ctl start`. `addon rollback` runs the same step for the version it goes back to.

Without `-y` an upgrade asks for confirmation on a terminal and refuses to run without one. A
Keycloak client or secret the new version brings is listed at the end as a manual step, as after
`install`.

##### Images named in the `.env` of an add-on

Some add-ons ship their images as active values of `.env.example`, for example
`PAPAIA_FLOW_IMAGE=ghcr.io/fidonis/papaia-flow:0.1.0@sha256:…`. `addon install` copies them into
`$PAPAIA_CONFIG_DIR/addons/<name>/.env`, where they win over the default of the compose file. An
upgrade moves them, so that the new version does not run with the images of the old one:

| Value in the `.env` | What the upgrade does |
| --- | --- |
| Still what the installed version shipped (or the one before it) | Replaced by the value of the new `.env.example`, or removed when that does not set the key, so that the default of the compose file applies |
| Anything else, for example an image from a registry of your own | Stays. The containers of the new version run it, and a warning names the key, your value and what the new version ships |

Only image references are touched: keys a compose file takes a whole image from, and values with
a digest. The plan and `--dry-run` list every change. `addon rollback` puts the old values back,
unless you changed them after the upgrade. `addon install --path=DIR` for an installed add-on
follows the same rule.

After an upgrade from before this rule, an add-on may still run the images of the version before:
`docker ps` shows them. The next upgrade moves these values too. To do it at once, run
`addon upgrade` with the directory the add-on is registered at; there is no way back from that.

##### Data in the directory of a version

A compose file can mount a folder by a relative path. Paperless does, unless the variables are set:
`${MEDIA_DIRECTORY:-./data/media}`, and the same for `EXPORT_DIRECTORY` and `CONSUME_DIRECTORY`. The
folder is then in the directory of the version. The next version is another directory and would
start without the documents, and whoever deletes the old directory deletes them.

So `addon upgrade`, and `addon install --path=DIR` for an installed add-on, refuse while there is
such a folder, an empty one too: a network share or a scanner may still write to it. Nothing is
moved automatically. The message names each folder and its variable with these steps:

1. `papaia-ctl addon stop paperless`
2. Move each folder to a fixed place below `PAPAIA_WORKSPACE_DIR`, with its owner and mode:

   ```bash
   sudo install -d -m 755 /srv/papaia/workspace/addon-data/paperless
   sudo mv -T /srv/snapshots/4b1d7e90/paperless/data/media /srv/papaia/workspace/addon-data/paperless/media
   ```

   The same for `export` and `consume`. Not below `PAPAIA_CONFIG_DIR`, where a backup of the
   add-on leaves folders out, and not elsewhere on the host, where papaia-manager cannot see them.
   `-T` refuses a target that holds files; on macOS leave it out and check that the target does
   not exist.
3. Set the absolute paths in `$PAPAIA_CONFIG_DIR/addons/paperless/.env`, for example
   `MEDIA_DIRECTORY=/srv/papaia/workspace/addon-data/paperless/media`.
4. `papaia-ctl addon start paperless`, check that existing documents open, and take a new backup.
   A restore point from before the move puts the folders back in their old place.
5. Point network shares and scanners at the new folders.
6. Repeat the upgrade.

The place stays the same for every later version. No command deletes it: after `addon uninstall
--purge-data`, delete it by hand.

After an upgrade from before this check, the documents of that time are in the directory of the
version before. The upgrade plan and `doctor` (`addon_data`) name the folder as long as that
version is recorded as `previous`. Do not delete it: stop the add-on, bring its files to the
folders the add-on uses now (`sudo cp -a -n <old>/. <new>/` adds what is missing and overwrites
nothing), and start it again.

`addon rollback` runs the same pipeline backwards: the gate against the current core, then the
registration and the bundle's `.env`, with the images it names, move back to `previous`, and the
add-on is recreated. It says whether data is reset. With `--restore-data` the restore point recorded by the upgrade is restored
with `restore-scoped` (the add-on is taken down, its volumes are replaced, and it comes back up);
data written since is lost. It cannot be combined with `--no-restart`, and it refuses, before
anything changes, when no restore point was recorded, the point is gone or `--identity` brings no
key that opens it. Files the newer version
keeps in its own directory stay there; the command names them before it asks and goes on.

`deployment.yaml` records the step back:

```yaml
addons:
  - name: paperless
    path: /srv/snapshots/9f3c1a2b/paperless
    version: 1.1.0
    active: true
    previous:
      path: /srv/snapshots/5d07e8c4/paperless
      version: 1.0.0
      restore_point: 2026-10-25_10-00-00   # absent when no restore point was taken
```

An upgrade in the directory the add-on is already registered at (a checkout pulled in place) is
accepted, but it keeps no `previous`, since the old files are gone. The exception is a retry of an
upgrade whose containers were never recreated from the new version (`upgrade_pending: true` in
the entry until the upgrade completes): it keeps `previous`.

### `status`

```bash
tools/papaia-ctl status [--json] [--profiles=LIST] [--addons] [--config-dir=PATH]
```

Read-only. Reports the declared state next to the live state, per module: the services the
Compose files declare for the active profiles, matched against the containers Docker reports.
A *module* is a `de.fidonis.module` label, not a Compose profile. One profile can bring up
several modules (`web-search`), and the `oauth2-proxy` profile is the module `auth`.

It costs one `docker ps -a`, plus one `docker inspect` for exited containers only, and starts,
stops and writes nothing, so it is cheap enough to run on a short interval.

A container of the core that runs although every profile of its service is off (a profile
that `setup` switched off since the last `start`) is named below the table, and `--json` lists
it under the optional key `inactive` (`name`, `service`, `profiles`). `papaia-ctl start`
removes such containers and keeps their data; `doctor` reports them as a warning of the check
`container_health`.

| Flag | Purpose |
|---|---|
| `--json` | Print the report as JSON; nothing else is written to stdout. The format is described by [`tools/schemas/status.schema.json`](tools/schemas/status.schema.json), and `schema_version` increases on a breaking change. |
| `--profiles=LIST` | Restrict the core section to these Compose profiles (comma-separated or repeated). A profile that is not in `COMPOSE_PROFILES` is rejected with exit code 2. |
| `--addons` | Include the active add-ons, each of which runs in its own Compose project. Without it only the core is reported. |

Status values, worst first:

| Value | Meaning |
|---|---|
| `missing` | Declared, but no container exists ("not deployed"): the profile was never started, or the container was removed. |
| `stopped` | Exited with an error, paused or dead, or exited cleanly although its restart policy (`always`, `unless-stopped`) says it should keep running. |
| `unhealthy` | The healthcheck fails, or the container is restarting in a loop. |
| `starting` | Created, or the healthcheck has not passed yet. |
| `unknown` | A Docker state `papaia-ctl` does not recognise. |
| `completed` | A one-shot job that exited with code 0 (for example the LocalAI model download). It does not count against its module. |
| `healthy` | Running with a passing healthcheck, or without a healthcheck, which is not treated as a problem. |

A module takes the worst value of its containers; the `aggregate` of the core and of the add-ons
takes the worst value of their modules. `modules` lists the worst first, and `groups` maps every
active Compose profile to the modules it brings up.

```json
{
  "schema_version": 1,
  "generated_at": "2026-09-27T10:15:00Z",
  "platform_version": "1.9.0",
  "compose_project": "papaia",
  "docker": { "reachable": true, "reason": null },
  "modules": [
    { "name": "keycloak", "kind": "core", "compose_project": "papaia",
      "profiles": ["keycloak"], "declared": true, "status": "healthy",
      "containers": [
        { "name": "papaia-keycloak-1", "service": "keycloak", "role": "identity-provider",
          "state": "running", "health": "healthy", "status_text": "Up 2 hours (healthy)",
          "host_ports": [8110] }
      ] }
  ],
  "groups": [
    { "profile": "keycloak", "modules": ["keycloak"], "containers": 2, "status": "healthy" }
  ],
  "aggregate": { "core": "healthy", "addons": null }
}
```

If the Docker daemon cannot be reached, the report says so (`docker.reachable` is `false`, there
are no modules and the aggregate is `unknown`) instead of listing every service as `missing`:
not knowing is not the same as knowing it is gone. The exit code is 0 whenever a report was
produced, and 2 when `setup` has not run yet or a flag is invalid.

In a distributed installation `status` asks every node and prints one report, a section per
node. The JSON keeps its shape and `schema_version` 1. It adds `node` to every module and
container, and `nodes`: every node with its address, whether it answered (and why not), and
the release it runs. A node that does not answer contributes no modules, and
`docker.reachable` is then `false` for the whole report.

### `doctor`

```bash
tools/papaia-ctl doctor [CHECK...] [--json] [--skip=CHECK[,CHECK]] [--config-dir=PATH]
```

Preflight and diagnostics, to run before `setup` or `upgrade` and whenever something seems
wrong. Read-only: it never changes anything. It may take a few seconds (name lookups, port
probes) and is not meant for tight polling; use [`status`](#status) for that.

Every check reports `pass`, `warn`, `fail` or `skip` (not applicable here: offline, not set up
yet, nothing to look at). The exit code is 2 if any check is `fail`, otherwise 0. With
`--json` the same results are printed as a document described by
[`tools/schemas/doctor.schema.json`](tools/schemas/doctor.schema.json); each check carries the
raw values behind its summary in `details`.

| Check | Verifies | Result |
|---|---|---|
| `docker_version` | The Docker daemon is reachable and the Compose plugin is 2.20.0 or newer. | `fail` otherwise |
| `disk_space` | Free space for the config directory, `PAPAIA_BACKUP_DIR` and the Docker data root (skipped when the host cannot see it, as with Docker Desktop). | `warn` below 10 GiB, `fail` below 2 GiB |
| `docker_usage` | What Docker's data takes, from `docker system df`: images, containers, volumes and build cache, each with its size and the part the daemon calls reclaimable. It asks the daemon, so it also works where `disk_space` cannot see the data root (Docker Desktop, inside a container). | never `warn` or `fail`; `skip` if Docker cannot be asked, the call times out or the output is not recognised |
| `memory` | Total and available RAM (swap is reported in `details`), from `/proc/meminfo`. Where there is no `/proc` (macOS, Windows) only the total is known, from the Docker daemon. | `warn` below 8 GB total, or when less than 10 % or 1 GiB is available; never `fail` |
| `cpu` | Cores and the 5-minute load average per core. | `warn` at 1.0 or more per core; never `fail`; `skip` where there is no load average (Windows) |
| `profile_size` | CPU cores, memory and free disk against the [size profile](#size-profiles): before `setup` the smallest (`small-no-model`), afterwards `PAPAIA_SIZE_PROFILE`. `setup` runs the same check for the profile chosen in the question round before it writes anything. | `fail` naming every size that is missing; `warn` when a size cannot be read; `skip` for an installation without a profile |
| `gpu` | Only when LocalAI is enabled with a GPU image variant (`LOCALAI_IMAGE_VARIANT`). NVIDIA: `nvidia-smi` works, Docker has the `nvidia` runtime, VRAM use and temperature. AMD (`hipblas`): `/dev/kfd` exists and, if `rocm-smi` is installed, VRAM use and temperature. Intel and Vulkan: a render node under `/dev/dri` exists. | `fail` if the configured variant cannot start (driver, runtime or device missing); `warn` from 90 % VRAM or 85 °C, or for Vulkan without a render node (LocalAI then runs on the CPU); `skip` for the CPU image, for the native runtime, when LocalAI is not enabled, and, inside a container, for everything but NVIDIA (see below) |
| `localai_native` | Only with `LOCALAI_RUNTIME=native`: the native LocalAI answers on `/readyz` (on the host at `127.0.0.1`, inside a container at `host.docker.internal`), the installed binary is the release the checkout pins and, on the Mac, the state of its launchd job (`launchctl print`). | `warn` when it does not answer, is not installed or is another version, when the job is loaded but LocalAI does not answer, when the job is not loaded although the stack runs, or when the job is still loaded although LocalAI is switched off or runs in its container; never `fail`; `skip` for the container runtime and while LocalAI is off (unless the job is still loaded) and while the stack and the job are both stopped |
| `ports` | The host ports the active core services publish are not in use. A port held by a container of this installation counts as free. | `fail` if another process holds one |
| `dns` | The public hostnames in the configuration resolve from this host. Local names and IP addresses are not looked up. | `warn` if a name does not resolve, `skip` if the resolver cannot be reached |
| `time_sync` | The system clock is synchronized by NTP (`timedatectl`; inside a container the kernel's own state, see below). OIDC tokens and TLS certificates are only valid within a time window, so a drifting clock breaks logins in confusing ways. | `warn` if not synchronized; `skip` where neither is usable |
| `certs` | Days until expiry of `certs/*.crt` and of the Let's Encrypt certificates under `infra/nginx/nginx-letsencrypt/live/`. Needs `openssl`. Also: no private key in `certs/`, which services mount (`*.key` or a PEM private key block). | `warn` below 30 days, `fail` below 7 days or expired, or a private key in `certs/` |
| `smtp` | Only while the `smtp` profile is on: the [mail relay](#outbound-mail) container runs, the mail server behind it answers (greeting, EHLO, STARTTLS or TLS and the login; no mail is sent), and how many messages wait in the relay's queue. Reports `not configured` while the profile is off. | `fail` for a mail server that does not answer (notices and warning mails stop); `warn` for a stopped relay or a non-empty queue; inside a container the mail server is not contacted (see below) |
| `mail_answer_file` | The mail answer file `smtp.env` the [question round](#question-round) named (row 9): only its path and whether it still exists are read, never its content. | `warn` while it exists (it holds the mail password the relay keeps on its own) or cannot be looked at; `pass` once it is deleted; `skip` without a mail answer file and inside a container |
| `alerting` | Operator alerting (see [docs/alerting.md](docs/alerting.md)): `ALERT_MAIL_TO`, the mail relay and what runs `papaia-ctl checks run`. | `warn` while an address is malformed, while the mail relay is not set up, and while no timer of `checks timer enable` is active and no check ran in the last 15 minutes; `pass` otherwise; `skip` without `ALERT_MAIL_TO` and in a distributed installation |
| `addon_compat` | The verdict [`addon check`](#addon) computes for every active add-on. | `fail` where `start` would refuse the add-on, `warn` for `UNKNOWN` |
| `addon_files` | Every active add-on with a name of the suite holds the files of a release, or files you confirmed ([architecture](docs/architecture.md), "Names of the suite"). | `fail` for an add-on that is withheld, naming it, the files that differ and what to do, and for one the realm sync leaves out because of what it declares; `warn` for one listed in `PAPAIA_UNVERIFIED_SUITE_ADDONS` |
| `addon_data` | No active add-on keeps data in the [directory of its version](#data-in-the-directory-of-a-version), no files were left in the version before, and every data folder can be reached from here and is in the newest restore point of the add-on. | `warn`, naming each folder; never `fail` |
| `container_health` | The module status from [`status`](#status), including add-ons. | `fail` for `stopped` or `unhealthy`, `warn` for `missing`, `starting`, `unknown` or an unreachable daemon |
| `model_gateway` | LiteLLM's container runs and LiteLLM answers `GET /health/readiness`, asked inside its container (the master key stays there). | `fail` for a stopped container, no answer or not ready, and for an agentgateway that still runs an earlier version of its rendered configuration; `warn` for what is left to do with agentgateway, such as a `RAG_EMBEDDINGS_MODEL` that names none of its embedding routes, or a knowledge map that ranks by words only because it has none; `skip` without the `litellm` profile |
| `model_ready` | The default model (`PAPAIA_DEFAULT_MODEL`) answers one request for one token through the alias `papaia-chat`, bounded at 30 s; only status code and seconds are read. | `fail` for an error answer or no answer within 30 s; `skip` while the gateway does not run or no default model is set |
| `model_gateway_content` | The rendered model gateway configuration (`ai/litellm/config.yaml`) and `ai/litellm/.env` keep no request or response content: prompts out of the spend logs, message logging off, key details redacted, no logging callback, no response cache, no `DEBUG` log level (see [docs/model-gateway.md](docs/model-gateway.md#no-stored-contents)). With the profile `agentgateway`, its rendered configuration sets the logs, the request log and the person of a row as `render` does, and holds no setting under `config` or `llm.policies` that `render` does not write. | `fail` when content would be kept or the configuration cannot be read; `skip` without a gateway |
| `model_usage` | The request log of agentgateway (profile `agentgateway`): its database runs, the trigger that keeps it to metadata is there, no payload is stored, the columns an export reads exist, and no row is older than the retention (see [docs/model-gateway.md](docs/model-gateway.md#usage-and-personal-data)). | `fail` for a stopped database, a missing trigger or column, stored content, an unusable pseudonym key or retention setting; `warn` for rows older than the retention, or a log left on its volume while the profile is off; `skip` without the profile |
| `agentgateway_ui` | agentgateway's administration UI is configured (see [docs/model-gateway.md](docs/model-gateway.md#administration-ui)). | `warn` with the reason while it is off; `skip` without the profile |
| `modules` | One row per module of the platform catalog (`platform/services.json`, see `papaia-ctl catalog render`) and per active add-on: version and state from the catalog, the container state from [`status`](#status), the answer of `GET /healthz` of every running entry, and the network path to every core service the add-on attaches (`networks.attach`, read with `docker network inspect`). `/healthz` is asked from inside the module's own network by a short-lived probe container: the pinned `papaia-manager` image, never pulled, read-only, without capabilities, volumes or ports, removed when it exits. It sends no token and follows no redirect. Core profiles are asked from the core network (`DOCKER_NETWORK`). A core module whose container is not on that network, such as the connection registry of `connect`, and a tool server of a core profile that answers neither `/healthz` nor `/metrics`, such as the web search (`mcp-firecrawl`) or `qdrant-mcp` of `rag`, are reported with the health Docker gives their container instead, and the line names them (`judged by container health, not by the probe: …`). The manager is asked through its TLS bridge `manager-tls`, which its catalog entry names, and judged by the health of the manager behind it. | `fail` for a module that reports `down`, answers with a server error or does not answer from its network, for such a core container that is unhealthy or stopped, for an attached neighbour that is not on the add-on's app network or does not run, and for a catalog that cannot be read; `warn` for `degraded`, a missing `/healthz`, an answer outside the kit form `{"status": ...}` and a probe container that cannot start (for example the manager image is not on the host); `skip` without a catalog and without active add-ons |
| `revocations_age` | The gauge `revocations_age_seconds` every module reports under `/metrics` (age of the revocation list it last applied), read by the same probe. | `fail` above 300 s, `warn` above 60 s, when the gauge is missing or `/metrics` cannot be read; a module whose `/metrics` asks for the operations token is listed as `skip`, and so are the core modules `modules` reports by their container, each named in the line; `skip` without a catalog |
| `image_signatures` | Every running container of the core project runs an image pinned by digest, listed with that digest in the signed bill of materials of the checkout and signed with its key (see [Image pinning and signatures](#image-pinning-and-signatures)). | `fail` for an unpinned, unlisted or unsigned image, for a running image whose digest is not the pinned one, and while containers run without the pinned release key or bill of materials; `warn` if the registry cannot be asked (no connection, rate limit, server error) or Docker does not say what runs |
| `network` | Only with a SQL source: the direct route of `mcp-mssql` to it (see [docs/network.md](docs/network.md)). The network `<project>-sql-uplink` exists, is not internal, has the rendered range and no member other than `mcp-mssql`; `iptables -S` of the installation's chain equals the rendered host rules and its jump is the first rule of `DOCKER-USER`. | `fail` for a drifted, missing, misplaced or additional rule, another member or another range; `warn` when the network is not created yet or the rules cannot be read (not root, no `iptables`, inside a container); `skip` without a SQL source |
| `egress` | The single exit (see [docs/egress.md](docs/egress.md)): the always-on `egress` profile is on, `papaia-egress` runs, and its configuration `infra/egress/egress.json` holds a source and an attachment override for every active add-on that declares an egress network. | `fail` when the service does not run, the configuration is missing or lacks an add-on, or an add-on needs the exit while the profile is off; `warn` when the profile is off and no add-on needs it (`setup` turns it back on); `skip` where the service runs on another node |
| `source_protection` | Only with a SQL Server source (`mssql-mcp-rbac` add-on): the SQL Server version and the encryption in effect per database, as the server's own commissioning check reports them (`docker exec` of `selftest` in its container; it reads, it changes nothing). | `fail` for an unsupported version, weaker encryption than required, a failed login or a server container that does not run; `warn` for what the server reports as a warning (for example no TDS 8.0 on SQL Server 2019); `skip` without a SQL Server source |
| `lifecycle` | Only while the `lifecycle` profile is on: the health report of `papaia-lifecycle` (see [docs/lifecycle.md](docs/lifecycle.md)), read with `docker exec`: the age of its last reconciliation independent of events, deactivated accounts still holding a consent, the revocation list, gap revokes and accounts it could not revoke. One `docker inspect` of the containers of the core and the add-ons also shows who can reach the volumes of the revocation list (`<project>-revocations` for the servers of add-ons, `<project>_papaia-security-state` for the core modules), whatever way the mount came about (a variable, `extends` or `include` in an add-on's compose file passes the compatibility gate, the running container does not). | `fail` when the last reconciliation is older than 2 h or none has run, a deactivated account holds a consent, the list is old, missing or does not verify, the service does not run, or a container other than `papaia-lifecycle` can write one of the two volumes; `warn` for a gap revoke in the last 7 days, a parked event, an account outside the group of persons, a container that reads a volume of the list without a claim to it (an add-on service that is not under `revocations:`, any add-on service for `papaia-security-state`), a service declared under `revocations:` that runs without the list (`addon start` makes the container again) and mounts that could not be read; `skip` while the profile is off or where the service runs on another node |
| `startgate` | Only while the `lifecycle` profile is on: the core start gate from the health report of `papaia-lifecycle` (see [docs/lifecycle.md](docs/lifecycle.md#core-start-gate)): whether the edge is open, whether the state is behind the erasure journal, a failed replay, an override and accounts the replay deactivated. | `fail` while the gate is closed (checking, behind, target unreachable, replay failed) or a person of an override was locked afterwards (until `papaia-ctl startgate acknowledge`); `warn` while an override is in effect and for accounts deactivated by the replay (`credential_replay`, `role_replay`); `skip` while the profile is off or where the service runs on another node |
| `state_epoch` | The data state against the erasure journal (`$PAPAIA_BACKUP_DIR/erasure-journal/epoch`), the add-ons' pending `erasure-replay`, the start gate and the mirror. | `fail` while an add-on has not applied its journal, while the start gate is behind or its replay failed, and for a damaged `epoch`; `warn` while the target or the mirror cannot be read and while the start gate raised the generation beyond the one `recover-snapshot` confirmed (a returned snapshot is not finished), and while deletions a restore without the `lifecycle` profile could not apply are not confirmed ([docs/lifecycle.md](docs/lifecycle.md#restore-without-the-lifecycle-profile)), and while a journal at the target that ended before an add-on's data is not confirmed ([docs/lifecycle.md](docs/lifecycle.md#a-journal-at-the-target-that-ends-too-early)); the last `person verify-erasures` (`fail` while its findings hold the start gate, `warn` for findings or parts not checked); `skip` without a backup target or an erasure journal |
| `siem` | Only while the `audit` profile is on: the SIEM report of `papaia-audit` (see [docs/audit.md](docs/audit.md#siem)), read with `docker exec`: backlog, lag and failing deliveries per target, targets no longer configured that hold events back, the last hourly chain verification, the sources `papaia-audit` refuses ([a taken number](docs/audit.md#a-source-that-started-over-audit-continue) or [missing rows](docs/audit.md#a-source-with-missing-rows---accept-gap)), and the fill level of the `papaia-audit-db` volume (`df` in its container). | `fail` when a target has taken no events for more than 10 minutes, a source is refused, a chain does not verify, the volume is 95 % full or more, or the service does not run; `warn` for more than 60 s behind, from 80 %, for a removed target that still holds events back, when no target is set, when the hourly verification is missing or older than 2 h, when `PAPAIA_OPERATIONS_MAIL` is set without an active mail relay, and for a running add-on that has had an audit certificate for more than 2 h and never had an event stored; `skip` while the profile is off or where the service runs on another node |
| `audit_outbox` | The audit outboxes of the host's sources, the model gateway (`litellm`) and `papaia-ctl` itself (`audit/outbox/`, see [docs/audit.md](docs/audit.md#rows-papaia-audit-refuses)): rows waiting for `papaia-audit`, the age of the oldest, entries in quarantine, the circuit breaker and the size of the quarantine. Reads the files only: the rows an add-on keeps in its own database are not seen, and the line names the active add-ons for that reason. The age from which it warns is `PAPAIA_AUDIT_OUTBOX_WARN_MINUTES` of the root `.env` (1 to 10080, default 60). | `fail` for a full quarantine (a row `papaia-audit` refuses then holds every later one); `warn` while the oldest row has waited longer than the threshold, while a quarantine holds an entry, while the circuit breaker holds refused rows, for a resume line no `audit_quarantine.resume` row of `papaia-ctl` backs, for an outbox or quarantine that cannot be read and for a threshold that is no number of minutes; `skip` without an outbox |
| `identity` | Only with a federation (`security/idp.yaml`, see [docs/federation.md](docs/federation.md)): the status sync of `papaia-lifecycle` with the upstream directory, from the same health report. | `fail` when the status sync has failed for longer than 300 s, has not succeeded in the last 300 s or never ran, when `idp.yaml` or the group map is not usable, when the `lifecycle` profile is off or the service does not run; `skip` without a federation or where the service runs on another node |
| `upgrade_changes` | The change manifests of the installed versions (see *Change manifests* under [`upgrade`](#upgrade)): required actions an upgrade recorded as open and known gaps that apply. | `fail` for an open required action (until `upgrade --resume` or `upgrade --verify-changes` finds it done) and a manifest or `changes/answers.json` that cannot be read; `warn` for each known gap that applies, naming its check; `skip` without manifests and recorded answers |
| `overlay_drift` | How far the overlay files and the Compose overrides you added are from the standard (see *How far your files are from the standard* under [Configuration & render lifecycle](#configuration--render-lifecycle)): redundant keys, keys the standard changed or lost, files that cannot be compared. | `pass` with nothing redundant, conflicting or orphaned; `warn` for redundant keys, for a file or baseline that cannot be read, and for conflicting or orphaned keys, which `fail` under security profile `kritis`; `skip` without a setup or without `src/docker-compose.yml` |
| `rollback_window` | The rollback key of the last upgrade (see *Rollback key* under [`upgrade`](#upgrade)): how long `rollback` still works without the operator key, and the window (`PAPAIA_ROLLBACK_WINDOW_HOURS`). | `fail` for a key still there after its window or after its run ended, for a key file or folder others can read, a key without a recorded upgrade older than 168 h and a window outside 24–168 h; `warn` for a younger key without a recorded upgrade; `skip` without a rollback key |
| `paperless_gate` | While an active add-on serves `mcp-paperless`: the name list of the Paperless gate `security/paperless-gate/users.json` exists and is in the gate's format; with an external identity provider it also matches the names in `security/paperless-gate-users.yaml` (see *The Paperless gate's name list with an external identity provider*). With the bundled Keycloak, whether it matches the realm is part of `realm`. | `fail` for a missing list (the gate does not start), one that cannot be read and, with an external provider, a stale one (`papaia-ctl realm sync` rewrites it); `warn` for an empty list and for names not yet kept in the operator file; `skip` without such an add-on and inside a container |
| `people_members` | Modules that list their persons at `papaia-people` (a declared service account with the audience `papaia-people`, [docs/people.md](docs/people.md#module-members)). | `warn` while the profile `people` is off or a module waits for `addon members allow`; `skip` without such a module |
| `realm` | The realm matches the declarations: `papaia-ctl realm sync --check`, without a write. A removed scope assignment of a client shows up here. | `fail` for every deviation (`papaia-ctl realm sync` corrects it) or a refused declaration; `warn` when the comparison could not run; `skip` with external OIDC, before the sync account exists, inside a container and while Keycloak is not healthy |
| `pairings` | Every exchange-right pairing of the installed suite's bill of materials is recorded (see *Pairings* under [`setup`](#setup)): the realm sync assigns nothing for one nobody confirmed, and the checklist for an external OIDC provider does not name its token exchange. A pairing that waits for a second person counts as recorded. | `warn` for pairings that are not recorded and for a bill of materials that cannot be read; `skip` in a checkout without a bill of materials |
| `person_export` | Archives of information requests without an account in `state/person-export/` (see [docs/person-requests.md](docs/person-requests.md)). | `warn` while an archive waits for its hand-over; `fail` for one older than 14 days or a folder others can open; `pass` without any |
| `erasure_journal` | Only while the `lifecycle` profile is on: every file of `$PAPAIA_BACKUP_DIR/erasure-journal` and the bind mounts of every container of the core and the add-ons (see *Each module reaches its own journal alone* under [`restore`](#restore)). | `fail` for a missing folder (target not mounted), a container other than `papaia-lifecycle` that can write the folder, the backup target, `epoch` or a journal not its own (a shared read-write mount), a journal or `epoch` that is a link, has a second name, belongs to another account or can be written by others, and a journal holding a line of another module; `warn` for an add-on that can read journals not its own and when Docker does not answer; `skip` while the profile is off |
| `halt` | The platform's emergency halt (`state/halt.json`, see `papaia-ctl halt`). | `fail` while the halt is set (every write, send and delete is stopped) and for a halt file that cannot be used, which every service treats as set; `skip` before the first start |
| `edge_app_origin` | Studio app hosts at the edge (see [Studio app hosts at the edge](#studio-app-hosts-at-the-edge)): the bundled proxy holds the current refusal of writes from the app hosts in `http_top.conf` and `server_proxy.conf` (counting the refusals in its audit log), and no cookie an anonymous browser gets from a platform host, the sign-in included, carries a `Domain` that covers an app host. | `fail` for a missing or outdated refusal (run `npm-provision`), a covering cookie (named with its host, never its value) or an unusable app domain; `warn` for a host that could not be read, a proxy that does not run or an external proxy (it must refuse the writes itself); `skip` without a proxy, without host names or while the bundled proxy is not enabled |
| `idp_console` | The window in which the bundled proxy serves Keycloak's admin console (see [Keycloak admin console window](#keycloak-admin-console-window)), from its record in `infra/keycloak/console-window.json`. | `warn` while a window is open (until when, by whom, why), for a record that cannot be read and for one the installation no longer allows; `pass` without an open window; `skip` where the installation has no windows (`KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` 0, `kritis`, another identity provider or proxy, distributed) |
| `ctl_runtime` | The runtime environment `papaia-ctl` runs every command from (`tools/.runtime/current`): present, built for this checkout's `tools/runtime.lock`, writable by neither the group nor everyone and owned by root or the owner of `tools/` (the same for the base interpreter, standard library and shared Python library it runs on), its interpreter runs and imports the kit and PyYAML. `papaia-ctl doctor` builds a missing one first, and one a container left unusable. In a container: the environment in `tools/.runtime-container`, or the container's Python. | `fail` for a missing, stale or unsafe environment, with `papaia-ctl setup` as the fix; `skip` for a checkout without `runtime.lock` |
| `rendered_files` | The rendered files the containers mount (`infra/keycloak/keycloak.conf`, the realm import, the login theme, the LibreChat, LiteLLM, SearXNG and LocalAI configuration): everyone may read each file and list each folder, since Keycloak and the other services that do not run as root read them as an account of their own. `papaia-ctl` writes them with mode 644 (folders 755) whatever the umask of the shell that runs it; a render under `umask 077` before 1.13.0 left them 600 and 700. The realm import holds client secrets, so the folder `infra/keycloak` around it is 700; `.env` files are 600, no container reads them. | `fail` for each path a container cannot read, with `papaia-ctl start` (which renders again) as the fix; `skip` before the first render and on Windows |
| `env_files` | The `.env` files of the core and of every active add-on, in `PAPAIA_CONFIG_DIR` and in the checkouts, and the folder `infra/keycloak`: they hold passwords and keys, and no container reads them (Compose passes the values as environment), so each file is 600 and the folder 700. | `fail` for a file or the folder the group or others may read or write, with `papaia-ctl start` (which narrows them) as the fix; `warn` for a file another account than the owner of its folder owns, which a run with sudo before 1.14.0 left to root (`sudo tools/papaia-ctl start` hands it back); `skip` on Windows |
| `rag` | The [RAG system](#rag-system) while its profile is on ([docs/rag.md](docs/rag.md)): its text extractors (Tika) sit on internal networks only, so they cannot open a connection out of the host (read with `docker inspect` and `docker network inspect`), and the search server and the ingester call the model gateway with module keys of their own, not with its master key. | `fail` for an extractor on a network that is not internal, with `papaia-ctl start` as the fix; `warn` when the networks cannot be read and while `QDRANT_MCP_EMBEDDING_API_KEY` or `QI_EMBEDDING_API_KEY` still holds the master key (`papaia-ctl start` replaces it); `skip` while the profile is off or runs on another node |
| `rag_encryption` | With the `rag` profile on a Linux host: Docker's data root, where the volumes of Qdrant and the ingester lie, is on dm-crypt/LUKS (`lsblk` shows a `crypt` device below it) or on an encrypted ZFS dataset. | `warn` when it is neither; `skip` off Linux, when it cannot be told (Docker's data root or its device unreadable), while the profile is off or runs on another node |
| `extract` | The [text extraction of the workplace](docs/extraction.md): `papaia-extract` and the Tika server it has parse the files run and are healthy (the health of `papaia-extract` covers that Tika answers), and both sit on internal networks only. | `fail` for a service without a container, stopped or unhealthy, and for one on a network that is not internal, with `papaia-ctl start` as the fix; `warn` while a service starts or its networks cannot be read; `skip` while the profile `work` is off or runs on another node |
| `approvals` | The four-eyes rule `approvals.four_eyes` as the platform catalog publishes it (see [`settings`](#settings)): `on` or `off`, and whether it is the default, set, or fixed by security profile `kritis`. | `fail` for a malformed `overlay/platform/approvals.yaml` and for a stored `off` in profile `kritis` (the catalog states `on` all the same) |
| `contact_point` | A contact point for users is set (`contact.name`, see [`settings`](#settings)); without one every module shows "Ansprechstelle nicht hinterlegt". | `warn` while none is set or while it is still the one `setup` derived (`Verwaltung von <domain>`), `fail` for a malformed `overlay/platform/branding.yaml` |

Before `setup` has run, the checks that need the installation's configuration report `skip`
instead of failing. `--skip` takes check names (comma-separated or repeated) and reports them as
`skip` without running them, for example `--skip=dns,certs` on a host without internet access.
Check names given as arguments run those checks only, for example `papaia-ctl doctor lifecycle`;
the exit code follows the same rule.

`docker_usage` is a report, not a verdict: how much room is left is `disk_space`'s question, and how
much Docker may take is yours to decide. "Reclaimable" is Docker's word for what no container uses
right now, which for volumes is not the same as safe to delete. Sizes are Docker's own decimal
figures with four significant digits, so the byte counts in `details` are as exact as that. The
daemon works out the size of every volume to answer, which took about 1.5 s on a stack with 75
volumes and grows with the data; the check stops waiting after 20 s, and `--skip=docker_usage`
leaves it out on a host where that is too slow. Anything that runs `doctor` on a timer should skip
it or accept that cost on every run.

Memory, CPU load, VRAM use, GPU temperature and clock drift never make `doctor` fail: a busy host
is not a broken installation, and `doctor` is also the preflight before `setup` and `upgrade`. GPU
utilization is reported in `details` but does not count, because it is high during any inference.
Only a GPU variant that cannot start is a `fail`. The thresholds are constants at the top of
[`tools/lib/doctor.py`](tools/lib/doctor.py).

Run inside a container, as `papaia-manager` does, `memory` and `cpu` are correct (`/proc/meminfo`
and the load average describe the host), and the two checks that need the host's tools are read
another way:

- `gpu` for NVIDIA runs `nvidia-smi` inside the running LocalAI container with `docker exec`
  (bounded by `timeout` from inside, so a hung driver cannot outlive the check) and judges the
  answer by the same limits as on a host. The `nvidia` runtime is still asked of the Docker daemon.
  If LocalAI is not running, the image has no usable `nvidia-smi`, or Docker refuses the `exec`,
  the check reports `skip` with the reason: from inside a container that says nothing about the
  driver, so it is never a `fail`. AMD, Intel and Vulkan still report `skip` there, because
  `/dev/kfd` and the render nodes are the host's devices.
- `time_sync` reads the kernel's clock state with `adjtimex(2)`, which only reads and needs no
  capability, and calls the clock synchronized when its estimated maximum error is under 16
  seconds, which is how `timedatectl` decides. It reports `skip` where the call is not available
  (not 64-bit Linux, or a container runtime that refuses it).

`smtp` does not contact the mail server from inside a container: `papaia-manager` runs `doctor`
on a timer, and the check would reach your provider on every run. Inside a container it reports
the relay's state and queue only, and says so; the handshake runs when you call `doctor` on the
host. The host has to be able to reach the mail server itself for that, which a server that
only the relay's Docker network can see (a test server, say) is not.

AMD utilization is read from the JSON of `rocm-smi`, whose key names differ between ROCm releases;
if they are not recognised the check passes and says that utilization was not measured.
Utilization is never measured for Intel and Vulkan GPUs.

Not covered: the base Python (`papaia-ctl setup` checks it before it builds the runtime
environment), the ports of add-ons, and certificates that were uploaded to Nginx Proxy
Manager instead of requested through it.

In a distributed installation the checks above describe the controller's own node, and three
checks are added (on one host they never appear). The controller reads the files where
`render`, `start` and `npm-provision` write them: in its configuration directory, not in its
node's bundle under `nodes/`. A check of a service that runs on another node is `skip` there
(the mail relay, the probe of a module of another node), and the node that runs it checks it;
a node skips what it does not run:

| Check | Verifies | Result |
|---|---|---|
| `nodes` | Every node answers and runs the controller's release. Each node's own `doctor` result is listed (worst status, failing checks). The node's clock is compared with the controller's: JWTs carry `exp` and `nbf`, so a deviation breaks sign-ins. | `fail` for an unreachable node, a version skew (run [`upgrade`](#upgrade)), a failing check on a node or a clock 60 s or more off; `warn` from 5 s |
| `links` | From the calling side of every link: a TLS handshake with the peer's link port, with the node's certificate, the link CA and the peer's name. Also the expiry of every node's link certificate. | `fail` for a peer that cannot be reached (the message names the firewall rule `<from> -> <to> tcp/<port>`) or a certificate that does not verify or has expired; `warn` 30 days before expiry (run `node renew-link`) |
| `file_modes` | The controller's config dir keeps the file modes it sets. The link CA and the link keys are written with mode 600; a Windows drive under `/mnt` in WSL2 mounted without the `metadata` option refuses or ignores that. `setup`, `start` (also of an existing installation) and `node sync` refuse such a config dir as well. | `fail` when a mode does not stick; move the config dir to a Linux filesystem (inside the WSL distribution) or mount the drive with `metadata` |

`--skip=nodes,links,file_modes` is accepted on every installation.

#### Causes in German

Below every `fail` row, `doctor` names the cause in one German sentence and the section of the
troubleshooting guide in the operations handbook (`siehe Handbuch §S-n`); `--json` carries the
same as `causes` (`text`, `section`, `reference`) on each failing check. The sentences of the nine
documented faults:

| Section | Fault | Check | Sentence |
|---|---|---|---|
| S-1 | Model gateway stopped | `container_health`, `model_gateway` | Das Modell-Gateway (LiteLLM) läuft nicht; Module können keine Modelle nutzen. |
| S-2 | Model not loaded | `model_ready` | Das Modell <name> ist nicht geladen; Anfragen schlagen fehl. |
| S-3 | Identity service stopped | `container_health` | Der Anmeldedienst (Keycloak) ist nicht erreichbar; niemand kann sich anmelden. |
| S-4 | Database of a module stopped | `container_health` | Die Datenbank von <Modul> läuft nicht. |
| S-5 | Emergency halt set | `halt` | Die Plattform ist per Not-Aus abgeschaltet (gesetzt von <Konto> um <Zeit>). |
| S-6 | Scope assignment removed | `realm` | Dem Client <id> fehlt der Scope <scope>; Zugriffe auf <Modul> werden abgelehnt. |
| S-7 | Data disk full | `disk_space` | Auf <Pfad> ist kein Platz mehr; Schreiben ist gestoppt. |
| S-8 | Certificate expired | `certs` | Das Zertifikat für <host> ist seit <Datum> abgelaufen. |
| S-9 | Mail server not reachable | `smtp` | Der Mailserver <host:port> antwortet nicht; <n> Nachrichten warten. |

A failing check none of them explains points at the diagnosis section of the handbook. The
sentences carry host names, paths, module, client and scope names, dates and counts, never a
secret or content.

### `logs`

```bash
tools/papaia-ctl logs <module|service> [--since=30m|DATE] [--lines=N] [--follow] [--config-dir=PATH]
```

The logs of every container of a module (`keycloak` or `papaia-keycloak`), of an add-on (its
name) or of one service, merged in time order. Each line shows the time, the service and the
correlation id (`X-Papaia-Correlation-Id`, `-` when the line has none), then the line as the
service wrote it, so one request can be followed through every service it touched. `--lines`
(default 1000, at most 10000) is per container; `--since` takes a duration (`30m`, `2h`) or a date
or time (`2026-09-27`, `2026-09-27T10:15:00Z`); `--follow` keeps reading until Ctrl-C.

### Logs and log rotation

Every service writes its log through Docker's `json-file` driver and keeps at most 5 files of 10
MiB, 50 MiB per container
([json-file driver](https://docs.docker.com/engine/logging/drivers/json-file/)). The core fragments
set this for each of their 71 core services; with every core profile on, the core's logs therefore
stay below 3550 MiB. Every active add-on gets the same rotation for each of its services through the
generated `overrides/addons/docker-compose.<name>-logging.override.yml`, which `addon start`
applies; add 50 MiB per add-on container to the bound. A container that is recreated starts a new
log.

### `support-bundle`

```bash
tools/papaia-ctl support-bundle [--out=FILE.tar.gz] [--lines=N] [--config-dir=PATH]
```

One archive for a support case, by default `support/papaia-support-<time>.tar.gz` in the config
directory, mode 600:

| File | Content |
|---|---|
| `doctor.json`, `status.json` | `doctor --json` and `status --json` |
| `versions.json` | Platform, Docker and Compose versions, add-on versions, the image of every container |
| `bom.yaml` | The bill of materials of the checkout (`compat/suite.yaml`) |
| `config.txt` | Every key of every `.env` in the config directory; values only for host names, URLs, ports, profiles, variants and models, otherwise `(set)` or `(empty)`; the add-ons of `deployment.yaml` |
| `logs/<project>/<service>.log` | The last `--lines` (default 1000) lines of every container |

Before anything is written, every file is masked: the installation's secrets (the values of
secret keys in every `.env` of the config directory and small secret files), private keys, age
keys, JWTs, bearer and basic credentials, API keys, mail addresses, values of password, token,
secret, `sub` and user name fields, and long random strings. Then every file is searched again;
a single hit stops the command with exit code 1 and nothing is written. An existing file is never
replaced. Writing the archive, or the stop, is one `papaia.audit/1` row in the audit outbox with
the correlation id the command prints. The archive holds what the masking leaves of the log lines;
read it before you pass it on.

### `metrics`

```bash
tools/papaia-ctl metrics [--out=FILE.prom] [--config-dir=PATH]
```

The platform's measurements in the Prometheus text format, on stdout or written atomically to a
`.prom` file for the textfile collector of a node exporter (run it from a timer, for example every
five minutes). It runs `doctor` and prints:

| Metric | Labels | Meaning |
|---|---|---|
| `papaia_check_status` | `check` | 0 pass, 1 warn, 2 fail (skipped checks are left out) |
| `papaia_certificate_days_left` | `file` | Days until a certificate expires |
| `papaia_module_revocations_age_seconds` | `module` | Age of the revocation list of a module |
| `papaia_audit_export_backlog`, `papaia_audit_export_lag_seconds` | `target` | Undelivered audit events per SIEM target and the age of the oldest |
| `papaia_backup_last_ok_age_seconds` | — | Age of the last successful restore point |
| `papaia_smtp_queue_messages` | — | Messages waiting in the mail relay |
| `papaia_status_sync_age_seconds` | — | Age of the last status sync with an upstream directory |
| `papaia_model_ready_seconds` | — | Seconds the default model took for one token |
| `papaia_metrics_generated_timestamp_seconds` | — | When the values were read |

No label carries a person. Request, error and duration counts per operation are the modules' own
`/metrics` endpoints.

### Configuration & render lifecycle

Understanding where state lives is the key to operating papAIa. There are **two** locations
for every `.env` file:

- **`$PAPAIA_CONFIG_DIR`** — the config directory, by default `../papaia-config`, a sibling of
  the checkout. This is the **single source of truth**. It survives `git pull`, and it is the
  only thing you need to back up.
- **`src/**/.env` inside the checkout** — **derived copies**, gitignored, consumed by
  `docker compose --env-file`. Never edit these; they are overwritten.

`PAPAIA_CONFIG_DIR` must be an **absolute path** — Docker Compose resolves relative paths in
`include:`d files against each file's own directory.

**When each file is written**

| Moment | What happens |
|---|---|
| First `setup` | Starts from the shipped `src/**/.env.example` and creates one `.env` per service directory, plus `deployment.yaml`. What a root `.env` prepared by hand sets (`PAPAIA_WORKSPACE_DIR`, a port, a URL) is kept; a service URL that still has the template's value is derived from the server URL. |
| Every `setup` | Resolves all values and fills `GENERATE_*` secrets, checks them, and only then writes each `.env` to **both** the config directory and the checkout, the root `.env` last. A `setup` refused by these checks writes nothing. |
| Every `start` | Copies the config directory's `.env` files into the checkout. A clean checkout — or a manually deleted `src/.env` — can therefore never start the stack with stale values. |
| `addon start` | Copies `addons/<name>/.env` from the config directory into the add-on's own directory. |

**When rendering happens**

On `setup`, on **every** `start`, and on every `addon install` / `start` / `remove` /
`uninstall`. There is no separate render command, and none is needed — rendering is
idempotent and produces byte-identical output for unchanged inputs.

Rendering merges three layers:

```
  repo base                 src/<target>
+ active add-on fragments   <addon-path>/integration/<target>
+ customer overlay          $PAPAIA_CONFIG_DIR/overlay/<target>
                            ─────────────────────────────────────
                          → $PAPAIA_CONFIG_DIR/<target>
```

Structured files (YAML / JSON) are deep-merged, with lists appended and de-duplicated. Any
other file type is taken wholesale from the highest layer that provides it. The overlay always
wins. A layer that does not parse stops the render with one `ERROR:` line that names the file
and the position (`overlay/ai/librechat/librechat.yaml: invalid YAML at line 7, column 3: ...`),
and a structured layer must have a mapping at the top level. In `ai/librechat/librechat.yaml`,
every name a model spec binds (`modelSpecs.list[].mcpServers`) must be a key of `mcpServers`
in the merged file: LibreChat would show the spec and let it answer without those tools, so
a spec that names another server (for example one renamed in the overlay) stops the render
with the spec, the server and the servers that are defined. Rename the server in the spec
too.

Every model spec of the merged `ai/librechat/librechat.yaml` also gets the tools a new chat
starts with, so nobody has to tick them in each chat. The installation setting
`chat.default_tools` (see [`settings`](#settings)) chooses them; by default web search
(`webSearch`, only while the `librechat-websearch` profile is on) and file search (`fileSearch`).
A spec that sets one of these flags itself keeps its value, so `webSearch: false` in the overlay
switches web search off for that spec.

In security profile `kritis` (`PAPAIA_SECURITY_PROFILE`) the default holds no web search, because
the queries a model builds from a chat leave the installation; file search stays. A value the
operator sets decides all the same: `papaia-ctl settings set chat.default_tools
webSearch,fileSearch` preselects web search there too, and `settings` and the render say so. A
spec of the overlay with `webSearch: true` keeps it. Users can still tick web search in a chat.
`papaia-ctl settings set chat.default_tools none` preselects no tool in any profile.

The installation setting `chat.default_mcp_servers` adds tool servers to the `mcpServers` of every
spec, after the ones the spec names itself, but only where the spec's model may receive what the
server returns: the highest data class of the server's operations in the platform catalog (after
the operator's ceilings) must not be above the class of the route of the spec's `preset.model`
in the gateway configuration the same render writes (see [model gateway](docs/model-gateway.md)).
LibreChat sends no class with a model request, so the gateway cannot tell a tool result from
what a person typed; the preselection is where the rule holds. A server the catalog does not
describe counts as `professional_secret`. A model without a route class counts as the lowest
class, and so does every model of a spec whose `preset.endpoint` does not lead to the gateway. A
chosen server the merged file no longer defines (its add-on was removed) is left out with a
warning and preselected again once it is back. A person can still tick any server in a chat;
the rule only decides what is ticked from the start.

The flags only take effect for model specs: a file
without `modelSpecs` stays as it is, and a chat with a model picked outside the specs starts
without them.

To see what a draft overlay would render to without writing anything, papaia-manager calls the
core's `render-preview` command (`python3 -m lib.cli --repo-root R --config-dir C render-preview
--target=<path> --overlay-file=<file>`). It prints one JSON document with the effective text of
the target now and with the draft.

Render targets: `ai/librechat/librechat.yaml` · `ai/litellm/config.yaml` +
`prometheus.yml` · `ai/localai/models.txt` + `models/` · `services/searxng/settings.yml` ·
`infra/keycloak/keycloak.conf`.

The same pass also bakes the Keycloak realm (substituting secrets into
`realm-import/papaia-realm.json`) and regenerates the Compose overrides in `overrides/` — one
per active add-on, attaching the core containers to that add-on's isolated bridge network, and
`docker-compose.litellm-config.override.yml` and `docker-compose.librechat-config.override.yml`,
which label LiteLLM and LibreChat with a hash of their rendered configuration so that `start`
recreates them when the configuration changes.

Every generated override starts with the line `# papaia-ctl: generated override, do not edit`
(one header for all generators; a generator's own comment may follow it). Do not edit these
files: the next render writes them again. A file you add to `overrides/` or `overrides/addons/`
yourself is yours and is recognised by the missing first line. Name it
`overrides/docker-compose.<own-name>.override.yml` (core) or
`overrides/addons/docker-compose.<add-on>-<own-name>.override.yml` (add-on), with a name of your
own that is neither an add-on's nor the name of a generated file.

**How far your files are from the standard.** `papaia-ctl overlay drift [--json]` compares every
overlay file and every Compose override you added with the **standard**: the same target
without your layer. For a render target that is the text the render writes without
`overlay/<target>` (the text `render-preview` shows as "current"); for Compose it is the base
files of the project (`src/docker-compose.yml` with its `include:`, or the add-on's own
`docker-compose.yml`) with the generated overrides merged over them. The standard is read from
the files and never from `docker compose config`, so a value that holds `${...}` is compared
as text: a literal `8080` against `${PORT:-8080}` counts as `overriding`, never as redundant.
Left out: `.env` values, `overlay/platform/` (owned by `papaia-ctl settings`),
`overlay/knowledge-map/`, edits in the checkout or in rendered targets, and every generated
override. A generated file an earlier release wrote before the marker line existed is listed
as "generated, not marked yet" until the next render marks it; it is never compared.

Each file is cut into units: a mapping per key, a list item as the render identifies it, the
entries of LiteLLM's `model_list` by `model_name`, a file the render replaces as a whole as one
unit (`*`). In Compose, `environment` and `labels` count per variable (list and mapping form
are the same), `command`, `entrypoint` and `healthcheck.test` as a whole, `volumes`, `devices`,
`secrets` and `configs` by their target in the container, `ports` by host address, published
port, target and protocol, `cap_add`, `dns` and the other sequences per item, and a service,
network or volume the standard has not at all as one unit. A unit has one class:

| Class | Meaning |
|---|---|
| `redundant` | The standard has the same value: the override does nothing. |
| `overriding` | The standard has another value that has not changed since the baseline: a deliberate customisation. A `!reset` or `!override` tag counts here unless the standard already has the result. |
| `conflicting` | The standard has another value and has changed it since the baseline. |
| `additive` | The standard has no such key and never had one. |
| `orphaned` | The standard had the key, its service or its target at the baseline and has not any more. |

`conflicting` and `orphaned` need the baseline, `changes/drift-baseline.json`, which holds the
sha256 of the standard's value at every path your files touch (never the value, which may be a
secret). `setup` and every completed upgrade write it, against the release then installed, so
"the standard changed" means: different from the last of them; a file it cannot compare keeps
its entry. Without a baseline (an installation that has not run `setup` or an upgrade of this
release yet) `overlay drift` says so and reports neither class. A file is `redundant`
when all its units are, `partly redundant` when some are, `conflicting` when any unit is and
`orphaned` when every unit is. The report ends with the distance, for example `distance: 2
files, 9 keys (5 overriding, 1 additive, 2 conflicting, 1 orphaned); 4 redundant keys can be
archived`. `--json` prints the same as `papaia.overlay-drift/1`
(`tools/schemas/overlay-drift.v1.json`): per file its class and per unit the path and class,
never a value; a list item is named `[#xxxxxxxx]` (eight characters of the hash of its
identity) and its position, except a Compose item that Compose itself keys by a name or an
address (a port, the target of a volume or device, a secret, `cap_add`, `dns`, `extra_hosts`
and the like), which is named by that key. A file that does not parse is listed as
`not compared` with the reason, in the text and in `--json`; it is never counted as
`redundant`. The command reports and changes nothing; it exits 0 whenever it printed a report
and 2 when the baseline file does not read.

**Putting a file aside.** `papaia-ctl overlay archive FILE [--redundant-only] [-y]` takes the
file as `overlay drift` names it (`overlay/ai/litellm/config.yaml`,
`overrides/docker-compose.<own-name>.override.yml`). Without the flag the file is moved; with
`--redundant-only` it is written again without the keys that do nothing (its comments are not
kept) and a file with nothing left is moved. Nothing is deleted: the original goes to
`$PAPAIA_CONFIG_DIR/overlay-archive/<timestamp>/<path>` with the mode it had, in directories
only its owner reads, and one row of the host's audit journal (event `overlay_archive`) says
what and where. Run with `sudo`, the folders and the archived file belong to the owner of the
configuration directory, not to root. A journal that cannot take the row does not undo the
archive: the command prints the warning and exits 0. It asks for a yes on a terminal; without
one it needs `-y`. A generated file is refused. The services that read the file are recreated
at the next `setup` or `start`.

**At an upgrade.** Stage 0 compares the files with the standard of the target release (the
installed release's code against the target's tree, as the rest of stage 0) and adds to the
walk-through of the change manifests: one `info` per `conflicting` or `orphaned` unit, key
`drift/<file>#<path>`, which needs an `ack` like every info (`-y` gives it; on a terminal the
whole group is acknowledged once); an acknowledgment changes nothing, it records that the
operator saw that the release changed or dropped what the file overrides. The redundant keys
are offered for archiving: only a yes on a terminal or `drift/archive: redundant` in the answer
file archives them, never `-y` alone. The run archives once restore point R0 is taken; a file
changed since stage 0 is left as it is. The dry run prints the distance and these entries;
`--dry-run --json` is unchanged. Each acknowledgment gets one audit row (event
`upgrade_change`, component `drift`); they are not part of `changes/answers.json`. The baseline
moves to the target's standard when the upgrade completes, not before. Stage 0 runs the
installed release's code, so an upgrade into the first release that has this check does not
ask yet; the baseline that upgrade writes makes the next one do.

`doctor overlay_drift` prints the summary. It passes when nothing is redundant, conflicting or
orphaned (`overriding` and `additive` keys are customising and never warn), warns for redundant
keys, for a file it cannot compare and for a baseline that does not read, and warns for
`conflicting` and `orphaned` keys, which fail under the security profile `kritis`.

**Directory layout of `$PAPAIA_CONFIG_DIR`** — it mirrors `src/`:

```
${PAPAIA_CONFIG_DIR}/
├── .env                    # stack-wide variables (source of truth)
├── deployment.yaml         # installation manifest
├── deployed.lock           # JSON summary of the last setup run
├── certs/                  # certificates only (local CA, Keycloak, edge CA, trust bundle); mounted into services
├── keys/                   # keys of the local CA and of Keycloak (0700); see below
├── ai/                     # librechat · litellm · localai · jinaai
├── infra/                  # keycloak (incl. realm-import/) · nginx · oauth2-proxy
├── services/               # searxng · firecrawl
├── manager/                # papaia-manager state: catalogs.yaml · installed.yaml
│                           #   tiles.yaml · jobs/ · audit.log
├── addons/<name>/.env      # per-add-on secrets
├── overlay/                # customer config overrides (highest merge layer)
├── overlay-archive/        # files `overlay archive` put aside, one folder per time (0700)
├── changes/                # answers.json (upgrade answers) · drift-baseline.json
└── overrides/              # Compose overrides: generated ones start with a marker line
```

`certs/` is mounted read-only into many services of the core and of the add-ons, so it holds
certificates only. The keys of the bundled Keycloak's TLS are in `keys/` (directory `0700`):
`local-ca.key` (`0600`) is mounted into no container, and `keycloak.key` is mounted as a
single file into Keycloak alone (`/opt/keycloak/conf/tls/keycloak.key`). Keycloak runs as
uid 1000; its key is `0600` on Docker Desktop, when the key belongs to uid 1000, and when
`papaia-ctl` runs as root in a configuration directory owned by root (the key is then
handed to uid 1000); otherwise it is `0644` inside the private folder. Releases up to 1.13
kept both keys in `certs/`: every render (`setup`, `upgrade`, `start`, also after the
restore of an older restore point) moves them to `keys/`, and `doctor` fails its `certs`
check while a private key is in `certs/`. An override or overlay that names
`certs/local-ca.key`, `certs/keycloak.key` or `/opt/keycloak/conf/certs/keycloak.key`
has to name the new place.

To customise a rendered config, drop your changes into `overlay/` — mirroring the target's
path — and run `tools/papaia-ctl start`. Overlay files survive every upgrade untouched.

### `deployment.yaml`

Written into the config directory on the first `setup` from `tools/deployment.template.yaml`
and refreshed on every subsequent run. It is the manifest for this installation, and it is
hand-editable for anything `papaia-ctl` does not manage.

```yaml
customer: papaia            # set from --env
platform_version: 1.0.0     # resolved from the VERSION file
hosting: self-hosted

core:
  profiles:                 # kept in sync with COMPOSE_PROFILES in .env
    - keycloak
    - oauth2-proxy
    - nginx
    - librechat
    - litellm
  inference: local-first
  addon_api: 1              # ADDON_API contract window served by this installation

addons:                     # managed by `papaia-ctl addon ...`
  - name: paperless
    path: ../papaia-addons/paperless
    version: 1.0.0
    active: true
```

Each `active` add-on contributes its integration fragments to the render and gets a generated
network-attachment override. Setting `active: false` — what `addon remove` does — takes it out
of both without discarding its secrets.

A distributed installation adds a `topology` block: which machines (nodes) there are, which one
is the controller that runs `papaia-ctl`, and which service runs where. Without the block the
installation is a single host, and nothing about it changes. See
[docs/adr/0009](docs/adr/0009-place-services-on-nodes-with-a-topology-block.md).

```yaml
topology:
  mode: distributed
  controller: internal        # runs papaia-ctl, holds the config tree and the CA keys
  link:
    port: 7443
  nodes:
    internal:
      address: 10.0.2.10
      executor: local
    edge:
      address: 10.0.1.10
      executor: ssh
      ssh: {user: papaia, port: 22}
      root: /srv/papaia-node  # the node's directory; its config dir is <root>/config
      gpu: none               # optional hardware hint for LocalAI
  placement:                  # service -> node; unlisted services stay on the controller
    nginx: edge
    keycloak: edge
    smtp: edge
    litellm: edge
```

The services that can be placed are `nginx` (Nginx Proxy Manager with its auth sidecar and
oauth2-proxy), `keycloak`, `litellm`, `librechat`, `websearch`, `localai`, `rag`, `smtp` and
`manager`. `manager` and `rag` always run on the controller, and `websearch` runs with
`librechat`. In distributed mode every render also writes one bundle per node to
`nodes/<name>/bundle/` in the config directory. A bundle holds only what that node's services
need: their `.env` files, rendered configuration and certificates, never the secrets of a
service on another node and never a CA key.

### `topology`

```sh
tools/papaia-ctl topology show [--json]   # nodes and where each service runs
tools/papaia-ctl topology validate        # exit 2 when the placement cannot work
```

`validate` names every problem before anything changes: a service on an unknown node,
`manager` or `rag` away from the controller, web search away from LibreChat, a LocalAI GPU
image on a node without that GPU, a link port that collides with a published port, or a public
URL with a port (in distributed mode the bundled proxy serves every URL by host name).

```sh
tools/papaia-ctl topology firewall [--format=table|json|csv]
```

`firewall` lists, in a distributed installation, the connections the installation opens
between its nodes: SSH from the controller to every other node, and the link port wherever a
service on one node calls a service on another. For the `dmz-split` example that is SSH and
7443 from internal to edge, and 7443 from edge to internal. On one host it lists the routes
of the [communication matrix](docs/network.md) that leave the host, with the configured
targets, and the host rules of the direct route to a SQL source. papaia never changes a
firewall itself.

### `node`

```sh
tools/papaia-ctl node add <name> --address=ADDR [--ssh=USER@HOST[:PORT]] [--root=DIR]
                          [--gpu=HINT] [--bootstrap=join|admin] [--admin=USER@HOST[:PORT]]
                          [--host-key-fingerprint=SHA256:...] [-y]
tools/papaia-ctl node list [--json] [--check]
tools/papaia-ctl node check <name> [--host-key-fingerprint=SHA256:...]
tools/papaia-ctl node remove <name> [-y]
tools/papaia-ctl node join-bundle <name> [--output=FILE]
tools/papaia-ctl node renew-link <name>
tools/papaia-ctl node sync <name>|--all [--checkout]
```

Nodes belong to a distributed installation. The controller talks to a node over SSH as the
unprivileged user `papaia`, with a key of its own per node (in `nodes/<name>/ssh/` of the
config directory, never copied anywhere). The node's `authorized_keys` entry allows exactly
one command, `papaia-ctl node-shell`. That command accepts a short list of verbs (start, stop
and inspect the node's services, install a bundle or a release, run a provisioning hook, make
the few key management calls of LiteLLM on its node, see
[docs/model-gateway.md](docs/model-gateway.md)),
refuses everything else, and writes one audit line per call to `<root>/audit.log` on the node.

`node add` enrols a node in one of two ways:

- `--bootstrap=join` (the default) writes a join archive: the checkout, an install script,
  the `authorized_keys` line and the fingerprint of the controller's key. Copy it to the node
  and run `sudo ./papaia-join-<name>/install.sh` there. Then confirm the node's host key with
  `node check <name>`.
- `--bootstrap=admin --admin=USER@HOST` does the same over your own admin login on the node.
  `sudo` asks for your password if it needs one. Nothing of that login is stored.

The node needs Docker with the compose plugin, Python 3.12 or newer with PyYAML, and an SSH
server. Its host key is pinned when the controller first connects: the fingerprint is shown
and has to be confirmed, or given with `--host-key-fingerprint` in scripts. `node sync` hands
a node its release and its bundle. `node renew-link` issues a new link certificate for the
node and restarts its gateway.

---

## papaia-manager

`papaia-ctl` is a CLI: precise, scriptable, and shell access on the host is the price of
admission. **papaia-manager** is the browser counterpart — an optional core service
(profile `manager`, port 8120) that lets an operator discover, install, start, stop,
upgrade, roll back and remove add-ons, see what the stack is running and how the host is
doing, see which models LiteLLM serves and what they consumed, take, schedule or replay a
backup, switch the optional modules on and off, edit the customer overlay, manage the
realm's accounts and roles, set up the [mail relay](#outbound-mail) and what it is used for,
manage the nodes of a [distributed installation](docs/distributed.md), with the optional
[RAG system](#rag-system) manage its connections, collections and ingest jobs and, with the
optional [knowledge map](docs/knowledge-map.md), see and govern what the AI reaches on the AI
map page, without ever opening a terminal on the host.

It does not reimplement any of it. Every mutating operation shells out to `papaia-ctl`, and
status queries read the same modules under `tools/lib/`, so the UI and the CLI cannot drift
apart in behaviour. Anything done in the browser is visible to the next `papaia-ctl` command
and vice versa; `deployment.yaml` stays the single source of truth for both.

```bash
tools/papaia-ctl setup --manager --manager-host=https://manager.example.com
tools/papaia-ctl start
```

`setup` prompts for it interactively (default: enabled) and derives `MANAGER_PUBLIC_URL`
from `--app-host` when `--manager-host` is omitted. `--no-manager` leaves the profile off.

### What it offers

| Surface | Contents |
|---|---|
| **Dashboard** (`/`) | Tile overview of the deployed applications, configured in `$PAPAIA_CONFIG_DIR/manager/tiles.yaml` and seeded on first run. `{{KEY}}` placeholders in tile links resolve against the core `.env`; each tile's `visibility: all \| admin` is filtered server-side, so an admin-only tile is absent from a regular user's response rather than merely hidden. Administrators edit it in the browser (groups, tiles, drag and drop, a live preview). Besides links, a group can hold *widgets*, cards that show one piece of live state and link to the page that explains it: the installed papAIa release, the age of the newest backup, free disk space, how many services run, open warnings and the nearest certificate expiry. They refresh on their own and read what the manager already knows instead of measuring again. The default tiles (LibreChat, LiteLLM, Keycloak, NGINX Proxy Manager and Qdrant) show an icon that ships inside the manager, so nothing is loaded from another site; the logos stay the property of their owners. |
| **Services** | What this deployment is configured to run, and how much of it is up. Containers are grouped into modules by the `de.fidonis.module` label, and the *declared* state is read alongside them, so a configured-but-never-started service reads as **not deployed** instead of silently missing. Starting and stopping happens per Compose profile — the granularity `papaia-ctl` accepts — with an optional `--clean-up` on every operation that stops something. A status row in the sidebar of every page summarises the core, the add-ons and the host for every signed-in role, as counts only. |
| **Add-ons** | Catalogues, install, start/stop, upgrade, rollback and removal. Each add-on resolves to one of `available`, `installed`, `running`, `inactive` or `unmanaged`, merged from the catalogue scan, `deployment.yaml` and live container labels. When a catalogue's manifest lists the software an add-on bundles (`components`), the gallery card names the primary components and the detail page lists all of them with their role, the version an update brings and the tags an operator pinned in the add-on's `.env`; the manager reads those itself, and [`papaia-ctl addon components`](#addon) prints the same on the command line. *Remove* takes the add-on's containers down before it marks the add-on inactive (volumes and configuration stay) and is refused while the add-on's `docker-compose.yml` is missing. An upgrade is reviewed first: *Review upgrade* stages the catalogue's version and shows what [`papaia-ctl addon upgrade --dry-run`](#addon) reports (compatibility, components, new and removed settings, the add-on's changelog) and asks for the values the new version needs; the upgrade then applies exactly that version with a restore point of the add-on. *Roll back* returns to the version before, with the code and configuration only or with the data of that restore point. The Add-ons page counts and lists the waiting upgrades. Upgrading and rolling back need a core with these verbs (1.8.0 or newer). The add-ons an add-on requires (`requires.addons`) are badges on its card and page, and *Install* stays disabled while one is missing, inactive or too old, unless warn mode lets [`papaia-ctl`](#addon) install anyway; the active add-ons that require an add-on are listed as *Required by*, and *Remove* and *Uninstall* are refused until they are gone. The maintenance actions an add-on declares (`actions`) are buttons on its page that run [`papaia-ctl addon run`](#addon) as a job, a destructive one after a confirmation; on a distributed installation they are refused, like the command. Requirements and actions need a core with these manifest fields (1.9.0 or newer). |
| **Models & Usage** (`/models`) | Which models LiteLLM serves and what they consumed: tokens, spend in USD and requests per day, for all models and per model, over the last 7, 30 or 90 days, this month or a custom range. Administrators only, and read-only: models, prices, teams and keys stay in LiteLLM's own Admin UI, which the page links to. The manager reads LiteLLM at `LITELLM_URL` with the master key from `ai/litellm/.env`, which it never shows or logs. Days are UTC days, and a model without a price shows no spend. |
| **Nodes** (`/nodes`) | Only on a [distributed installation](docs/distributed.md): the machines with their services, address, status, version and link health; adding a node with its enrolment commands, confirming its host keys, handing it its bundle and removing it. Each of these changes needs a fresh sign-in at Keycloak on top of the admin role. The other pages follow the nodes: Services has a section per node and acts on the node that owns a group, Host has a node selector, the widgets and notifications look at every node, Backup backs up one node or all and restores a node as a whole, Upgrade shows the release per node, and module, overlay and mail changes run on their node. While an upgrade has not finished or a node runs another release, every admin page says so and refuses what the core would refuse. On a single host none of this appears. |
| **AI map** (`/knowledge-map`) | The management side of the [knowledge map](docs/knowledge-map.md), for administrators only; while the `knowledge-map` profile is off, the page links to Settings > Modules. It shows which data the AI reaches, for whom, over which access path and with which model: the rendered map as a graph that can be viewed as a chosen role, every entry with its access paths and roles, the findings of the render, a routing test that asks the map server where a question would land for a set of roles without recording it, usage, gold-set runs and the refinements the map server mined from use, to accept or reject. Entries are created and edited as forms, an entry an add-on, a module or the inventory declares as an override of the changed fields only, and the operator files under `overlay/knowledge-map/` are edited in place; every change is a queued job that renders the map and puts the previous file back when the render refuses it. A *Governance* tab records owner, classification and personal data of each source and the tier of each model, shows the findings with what to change, accepts one until a date and exports the facts as `facts.json` or `facts.csv`. The manager reads the map from the configuration directory and the rest from the map server at `KNOWLEDGE_MAP_URL` with the `KM_ADMIN_TOKEN` from `ai/knowledge-map/.env`, which it never shows or logs. Neither the map nor the page restricts data access or model use. It needs a core that ships the `knowledge-map` profile (1.9.0 or newer). |
| **RAG** (`/connections`, `/collections`, `/embedding`, `/ingest/jobs`) | The management side of the [RAG system](#rag-system), for administrators only and only while the `rag` profile is active; without it the pages answer 404 and nothing new appears. *Connections* are the vector databases the system works with (the integrated Qdrant is created as `default`). *Collections* creates and deletes Qdrant collections and keeps the realm roles that may read or write each of them, in the format `qdrant-mcp-rbac` enforces. *Embedding* puts uploaded files, or files already in the documents folder, into a collection through the ingester. *Ingest Jobs* edits the ingester's jobs, shows their runs file by file and stores the credentials of remote sources encrypted. The dashboard gains a *Qdrant* tile for administrators. The ingester has no web interface of its own; these pages replace it. They need a core that ships the `rag` profile (1.5.0 or newer). |
| **Host** (`/host`) | The state of the machine under the deployment: memory, CPU load, GPU, clock synchronisation, free disk space and certificate expiry, plus what Docker's data takes. The manager measures nothing itself: it shows the verdicts of [`papaia-ctl doctor`](#doctor), so the page and a shell on the host cannot disagree about a threshold. It needs a core that ships `doctor` (1.4.0 or newer); on an older one the page says so. How often the host is re-measured is a setting. |
| **Backup / Restore** | `papaia-ctl backup` and `restore` from the browser, with the restore-point catalogue and a configurable retention period. Backups can run on a schedule (every day, on chosen days, every few hours or a cron expression, in a timezone of choice), run by a scheduler inside the manager, so the host needs no cron job or systemd timer. |
| **Users** (`/users`) | The accounts and the realm roles of the bundled Keycloak, without the Admin Console, for the identity role `papaia-admin` only (see [Access control](#access-control)). Create an account with a temporary password or a mailed link, enable or disable it, change its roles, reset its password, and view and end its sessions. The *Roles* tab lists the realm roles, creates and changes them and deletes one after showing who holds it; the roles the stack ships stay as they are. The page acts with the signed-in account's own Keycloak rights, so it needs a core whose realm gives `papaia-admin` the user and role administration rights (1.6.0 or newer; [ADR 0006](docs/adr/0006-manage-accounts-with-the-signed-in-users-token.md)). It does not exist where the accounts live in an external identity provider. |
| **Mail** (`/mail`) | Two tabs under *System*, for administrators. *Notifications* lets recipients (an email address or a webhook URL) choose which events they receive: a failed job, an overdue backup, a service that stopped or turned unhealthy, an available update, an expiring certificate and a new or changed high finding of the AI map; each event is reported once per occurrence and a webhook URL is never shown again after it is saved. *Mail Server* sets up the stack's outbound relay: the mail server behind it (host, connection security, port, login, write-only password, sender), a connection test that sends nothing, a test mail through the relay and the length of its queue. Saving is a queued job that runs the core's own `setup`; the relay itself needs the `smtp` profile ([Outbound mail](#outbound-mail), 1.6.0 or newer), and the page says so on an older core. |
| **Settings** | The manager's own configuration in three tabs. *Manager*: the name and second line at the top of the sidebar, an uploaded logo, and the interval of the Host page's measurements. *Modules*: the one place that switches the optional modules (LocalAI with its accelerator variant, web search, the RAG system, voice, the mail relay, the knowledge map, Mein Bereich and the connection registry) on and off; it asks what `papaia-ctl setup` asks where an answer is missing, and switching one off asks whether to keep its data and settings, delete the data, or delete both (the module's name has to be typed to delete); for the knowledge map a separate choice, off by default, also deletes the operator files. *Overlay*: edits the customer [overlay](#configuration--render-lifecycle) files for LibreChat, LiteLLM, SearXNG and Chatterbox (the speech synthesis of [voice](#voice-local-speech)) with a syntax check while typing, the effective result as a diff and **Apply** as a queued job that recreates the services reading the file; the previous version of every file is kept (the latest 20) and restored from a *Versions* tab. Switching on the RAG system and the mail relay, deleting a module's data or settings and the effective-result diff need a core with the module operations and `render-preview` (1.6.0 or newer); an older core still switches LocalAI and web search and switches modules off, keeping everything. |
| **Language** | The interface is in English and German. Every account chooses *Automatic*, *English* or *Deutsch* in the account menu at the bottom of the sidebar; the choice is stored on the server by the account's OIDC subject (`preferences.yaml`, part of a backup), so it is the same on every computer. *Automatic* follows the browser's language and falls back to `MANAGER_DEFAULT_LOCALE` in `src/manager/.env` (English unless set). Log lines, the audit log, job logs and the emails and webhooks of notifications stay in English. |

### Catalogues

A catalogue is a source of add-ons — a Git repository or a local directory — registered at
runtime rather than shipped with the Core, in
`$PAPAIA_CONFIG_DIR/manager/catalogs.yaml`. Each is scanned for top-level `papaia-app.yaml`
manifests. Installing materialises a **pinned snapshot at a specific commit**, so refreshing
a catalogue later never moves code out from under a running container. Every version gets a
directory of its own, `addons/_managed/<catalogue>/<revision>/<add-on>`, written once and
never overwritten. An upgrade is an explicit operation that the manager hands to
[`papaia-ctl addon upgrade`](#addon) after the review described above, and a rollback to
`papaia-ctl addon rollback` ([ADR 0008](docs/adr/0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md)).

### Access control

Authentication is native OIDC against the realm client `papaia-manager` — there is no
oauth2-proxy sidecar in front of it. Realm roles gate the UI, and the same dependencies
guard the JSON API:

| Variable | Default | Grants |
|---|---|---|
| `MANAGER_ADMIN_ROLE` | `manager-admin` | Every surface except Users — add-ons, catalogues, services, host, models, backup, mail, settings (modules and overlay), jobs, nodes, the AI map and, while the `rag` profile is active, the RAG pages |
| `MANAGER_USER_ROLE` | `user` | The dashboard only; admins hold it implicitly |
| `MANAGER_IDENTITY_ADMIN_ROLE` | `papaia-admin` | The Users page: accounts, roles and sessions of the realm. `manager-admin` alone is not enough |

An account holding neither the admin nor the user role is rejected at login. The variables live in
`src/manager/.env`, not in the root `.env`: the compose file never interpolates them, so a
root-level copy would resolve but never reach the container.

### Host requirements

The manager invokes `papaia-ctl`, which invokes `docker compose`, which resolves the
bind-mount sources in the Core and add-on compose files. Those paths must therefore mean
the same thing inside the container as on the host — **path parity**:

- `PAPAIA_WORKSPACE_DIR`, `PAPAIA_CONFIG_DIR` and `PAPAIA_BACKUP_DIR` are each mounted at
  their own host path, not remapped to `/workspace` or `/config`. `setup` stamps
  `PAPAIA_CONFIG_DIR` always. It derives `PAPAIA_WORKSPACE_DIR`, the directory that contains
  the checkout, and from it the default `PAPAIA_BACKUP_DIR` (`$PAPAIA_WORKSPACE_DIR/backup`)
  only when the checkout's directory is named `papaia`, because the manager imports `lib.*`
  from the fixed path `${PAPAIA_WORKSPACE_DIR}/papaia/tools`. Under any other name (`git
  clone … papaia-1.12`, a directory called `install`) the placeholder `/srv/papaia/workspace`
  of `src/.env.example` stays in the root `.env`, and `setup` warns about it (`WARNING:
  PAPAIA_WORKSPACE_DIR stays …`): the manager then finds neither the checkout nor `tools/`
  (its log says "workspace bootstrap skipped" and "not a git checkout"), its add-on and upgrade actions do not work, and without `--backup-dir` the
  backup target becomes `/srv/papaia/workspace/backup`. Either clone into a directory named
  `papaia`, or set `PAPAIA_WORKSPACE_DIR` in the root `.env` by hand to a directory whose
  entry `papaia` is the checkout, and pass `--backup-dir`; a value set by hand is kept on
  every later `setup`.
- `/var/run/docker.sock` is mounted, and `DOCKER_GID` must match the GID owning it inside
  the container. `setup` stamps it: on Linux from the socket on the host, under Docker
  Desktop on macOS as `0`. Check it with:

  ```bash
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock alpine \
    stat -c '%g' /var/run/docker.sock
  ```

- The container runs as the host `UID`/`GID` so that files it writes into the config
  directory keep the ownership `setup` established.

> **The `manager` profile therefore runs on Linux hosts and on Docker Desktop for macOS.**
> Docker Desktop on macOS shares `/Users` with its VM under the same path, so the workspace,
> configuration and backup directories must live below `/Users` (the default). Docker
> Desktop on Windows does not preserve host-path parity across its VM boundary; there,
> leave the profile off with `--no-manager` and drive the lifecycle through `papaia-ctl`.
>
> On macOS, browsers check Keycloak's certificate against the login keychain and reach
> Keycloak from the Mac itself. `setup` offers to trust the local CA there (or prints the
> `security add-trusted-cert` command) and reports when `host.docker.internal` needs an
> `/etc/hosts` entry.

Granting a container access to the Docker socket is granting it root on the host. That is
inherent to what the manager does, and the reason its access is role-gated and its
operations are recorded in `$PAPAIA_CONFIG_DIR/manager/audit.log`. Expose it behind TLS and
treat `MANAGER_ADMIN_ROLE` as a host-administrator role. With the manager profile the core also
starts `papaia-docker-gate`, a broker that allows only the status and `start`/`stop` of the
installation's containers ([docs/docker-gate.md](docs/docker-gate.md)).

### State

Everything the manager owns lives in `$PAPAIA_CONFIG_DIR/manager/`, so `papaia-ctl backup`
captures it along with the rest of the installation:

| File | Contents |
|---|---|
| `catalogs.yaml` | Registered add-on sources |
| `installed.yaml` | Which add-on came from which catalogue, at which commit |
| `tiles.yaml` | Dashboard tiles, grouped, with per-tile visibility |
| `settings.yaml` | The manager's own settings, one section per topic: branding and the host-monitoring interval |
| `branding/` | The uploaded logo |
| `preferences.yaml` | The interface language each account chose, keyed by its OIDC subject |
| `schedule.yaml` | The backup schedule |
| `notifications.yaml` | The notification recipients and what each receives (mode 0600: a webhook URL can carry a secret) |
| `notifications-state.json` | What the notification checks already reported, so a restart repeats nothing |
| `overlay-history/` | The previous versions of the overlay files edited on the Settings > Overlay tab (the latest 20 per file, readable by the owner only) |
| `jobs/` | Records of long-running operations, with their streamed log output |
| `audit.log` | Who triggered which operation |

The RAG pages keep their data in the RAG module's own directory instead, because the ingester
reads it from there: the catalog files `connections.yaml`, `jobs.yaml` and `secrets.yaml` in
`$PAPAIA_CONFIG_DIR/ai/rag/catalog/` and uploads that are still waiting for a run in
`$PAPAIA_CONFIG_DIR/ai/rag/documents/uploads/`. Comments in `jobs.yaml` are lost when the manager
writes it, and it keeps the previous content of `connections.yaml` and `jobs.yaml` as `.bak`. All
of it is part of the configuration directory and so of `papaia-ctl backup`.

The application itself ships as the pinned image `ghcr.io/fidonis/papaia-manager`, built by
[Fidonis](https://www.fidonis.de) in its own repository; `src/manager/` here carries only
the compose file and `.env.example`. Upgrading the manager is an image-tag change,
independent of the platform release cadence.

---

## Architecture overview

papAIa is structured in three tiers:

- **Tier 1 — Core** (always on): identity, ingress and inference, with the chat layer on by
  default and optional.
  Self-sufficient; no add-on required.
- **Tier 2 — First-party add-ons**: services maintained by [Fidonis](https://www.fidonis.de),
  plugging in through the add-on contract, version-pinned.
- **Tier 3 — Custom add-ons**: bespoke customer services following the same contract.

The split is deliberate. A stack that grows every service a single customer once asked for
becomes unmaintainable across a fleet, and a customer who cannot remove what they do not
need is not sovereign over their own deployment. Keeping the Core lean and everything else
behind one contract is how Fidonis runs the same artifact for every customer while each
installation contains only what that customer chose.

```
┌──────────────────────────────────────────────────────────────────┐
│  Workspace (parent directory of this checkout)                   │
│                                                                  │
│  papaia/             ← Lean Core (this repo)                     │
│  │  Keycloak · oauth2-proxy · Nginx Proxy Manager                │
│  │  LibreChat · LiteLLM · LocalAI · papaia-manager               │
│  │                                                               │
│  papaia-addons/      ← Add-ons (separate repos, opt-in)          │
│  │  paperless/       Document management + MCP bridge            │
│  │  <name>/          further first-party or custom add-ons       │
│  │                                                               │
│  papaia-config/      ← PAPAIA_CONFIG_DIR (generated state)       │
│     deployment.yaml  rendered configs  generated secrets         │
└──────────────────────────────────────────────────────────────────┘
```

### Request flow

A browser reaches the edge proxy on 80/443, which forwards to the target service. Services
with native OIDC (LibreChat, LocalAI) redirect the user to Keycloak's **public** URL to log
in; server-side token and JWKS lookups go to `keycloak:8443` over the internal network. That
split is why oauth2-proxy runs with `--skip-oidc-discovery` and three explicit endpoints:

| Variable | Purpose | Reachable from |
|---|---|---|
| `OIDC_AUTH_URL` | Browser redirect to the login page | Browser |
| `OIDC_TOKEN_URL` | Server-side code → token exchange | Containers |
| `OIDC_JWKS_URL` | JWKS for signature verification | Containers |

Services **without** native OIDC sit behind oauth2-proxy: Nginx PM calls `/oauth2/auth`
before letting a request through and bounces the user to Keycloak on a 401.

All core containers share one bridge network, `papaia-net` (or `papaia-<env>-net`).

### Published ports

Only the edge proxy publishes ports. It listens on `HOST_IP` on `INGRESS_HTTP_EXT_PORT` and
`INGRESS_HTTPS_EXT_PORT` (default 80 and 443), so a second stack can run next to one that
already holds 80/443 — set other values in `.env` and put the port into the public URLs.
`INGRESS_HOST_IP` binds the edge alone to another address; leave it empty on a single host.
The Nginx Proxy Manager API stays on `127.0.0.1` (`NPM_API_LOCAL_PORT`) for `papaia-ctl`.
The port defaults to 8181 for every installation; give a second installation on the same host
a port of its own in `infra/nginx/.env`. A start with `--profiles` that does not name `nginx`
provisions the proxy hosts only while this installation's own proxy manager runs, and the
provisioning stops before it logs in when the container that publishes the port belongs to
another Compose project.

Keycloak, LibreChat, LiteLLM, LocalAI, oauth2-proxy, papaia-manager, Qdrant and the NPM admin
UI publish no port of their own: browsers reach them by host name through the edge (below),
the services reach each other on `papaia-net`. [`security/published-ports.yaml`](security/published-ports.yaml)
lists the two ports outside the edge (the NPM API on loopback and the link port of a
distributed installation, which is published on the node's address and accepts mutual TLS
only). The test suite fails on any other published port, and the list only ever shrinks.

- **Keycloak's admin API** is not routed through the edge: the proxy host of `auth.<domain>`
  answers `/admin` with 403, except during a recorded window with an end time
  ([Keycloak admin console window](#keycloak-admin-console-window)). Each `start` and
  `npm-provision` restores that host's forward
  target and its advanced configuration (with the block), so put your own nginx lines on
  that host into a custom location, not into the advanced field; a certificate, forced SSL,
  HSTS and custom locations you set in the NPM UI are kept. The steps that call it (`keycloak-role-sync`, `realm-sync`,
  `post-restore`, the service accounts, the clients of an add-on) run on the stack network:
  on the host `papaia-ctl` starts them in a one-shot container with the papaia-manager image
  (read-only, no capabilities, no Docker socket), which is removed when the step ends. That
  image is checked against the bill of materials and pulled through `PAPAIA_IMAGE_MIRROR`
  like every image of the installation (see "Image pinning and signatures"). A failed
  `keycloak-role-sync` fails `start` (exit code 3, the cause and the retry command, no
  `start complete.`), as does a failed chat role of papaia-replay or a failed model key
  step; a failed `npm-provision` stays a warning.
- **Direct port access** (`--reverse-proxy-provider=no_proxy`, or `--allow-direct-port-access`)
  is the only way to publish the core ports again. `setup` writes them into the generated
  `overrides/docker-compose.direct-ports.override.yml` (with a digest; `doctor` fails on a
  hand-edited copy and on one left behind the edge). It refuses direct port access while an
  add-on with a header identity (`exposes` with `header_identity: true`), `me-web` or an
  add-on with delegation is active, and refuses any such service that publishes a port, also
  on `127.0.0.1`.

> **Upgrade note (1.10).** The core ports listed above are no longer published behind the
> bundled proxy. `setup` moves the addresses an earlier release derived
> (`https://<host>:8110` and the like) to the service's host name on the edge; an address you
> chose yourself is kept and must then be served by your proxy. A LAN address or a bare host
> name as `PAPAIA_HOST` needs `INGRESS_DOMAIN` (a domain whose names resolve to the host).
> Scripts that called a port directly (for example Qdrant on 6333) use the host name or run on
> `papaia-net`.
>
> `external_proxy` forwarded to those ports, on the same host or on another one. After the
> upgrade a proxy on the same host reaches the services by name on `papaia-net`; a proxy on
> another host needs the bundled edge ([External reverse proxy](#external-reverse-proxy)).
> `papaia-ctl upgrade` of 1.12.0 or later therefore stops in stage 0 for an `external_proxy`
> installation that crosses 1.10, until the proxy no longer uses the ports and
> `--external-proxy-checked` says so. An upgrade that crosses 1.10 starts from an older
> release, whose first phase has no such stop: move the proxy before it (see [First upgrade
> into the staged release](#upgrade)).
>
> Earlier releases published 80/443 on every interface regardless of `HOST_IP`. The edge
> follows `HOST_IP`: an installation with the bundled proxy and `HOST_IP=127.0.0.1` answers on
> loopback only. Set `INGRESS_HOST_IP=0.0.0.0` (or the host's address) in `.env` to keep the
> edge reachable from the network.
>
> In a distributed installation the node running the bundled proxy listens on its node
> `address` only, no longer on every interface. If users reach that node on another
> interface than the one the other nodes use (a dual-homed DMZ host), set `ingress_ip` on
> the node in the topology (`--node=NAME=ADDR,ingress_ip=IP` or `node add --ingress-ip=IP`)
> before upgrading; it moves only the edge.

#### Keycloak admin console window

Accounts and roles are managed on papaia-manager's *Users* page. For what only Keycloak's
own admin console offers (realm settings, flows, identity providers), the edge can serve
`/admin` of `auth.<domain>` for a short window with an end time
([ADR 0038](docs/adr/0038-open-the-admin-console-at-the-edge-for-a-recorded-window.md)):

```bash
tools/papaia-ctl keycloak-console open --minutes=30 --reason="Adjust the login flow"
tools/papaia-ctl keycloak-console status   # JSON: available, maximum, window
tools/papaia-ctl keycloak-console close    # end it early
```

- **Off by default.** `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` in the root `.env` is the
  longest window, from 1 to 120 minutes; 0 or unset refuses every window. `--minutes` must
  not exceed it. A new `open` during a window replaces it (end and reason from now).
- **Refused** under the security profile `kritis`, with an identity provider or proxy other
  than the bundled ones and in a distributed installation (exit code 2, with the reason).
- **The proxy ends it.** The window is written into the host's advanced configuration as a
  check of the proxy's clock on every request (OpenResty's `ngx_lua`): from the end time on,
  `/admin` answers 403 again without anything running, papaia-manager included. `start`
  and `npm-provision` keep a running window and remove an ended one; setting the maximum
  back to 0 removes it at the next `start`.
- **Recorded.** The window is `$PAPAIA_CONFIG_DIR/infra/keycloak/console-window.json` (mode
  0600): end, start, person, reason. Each open, close, refusal and removal is a row with the
  event `idp_console_window` in `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`;
  `--requested-by` names the person (papaia-manager passes the signed-in account), the
  host's login name otherwise. `doctor idp_console` warns while a window is open.
- **A door, not an account.** Signing in to the console is still Keycloak's: the `master`
  realm's `admin` (password in `infra/keycloak/.env`) or an account with the realm's admin
  roles. Everything changed in the console is outside papaia's records; prefer the *Users*
  page where it suffices.

### Host names and add-on interfaces

Every web interface gets a host name of one scheme; no proxy host is created by hand.

| Installation | Host name of an interface | Example |
|---|---|---|
| Server domain (`PAPAIA_HOST` is a fully qualified name, or `INGRESS_DOMAIN`) | `<name>.<domain>`, with the edge port when it is not the default | `https://flow.example.org` |
| Local (`localhost`, `host.docker.internal`, a loopback address), behind the bundled proxy | `<name>.<env>.papaia.localhost` with the edge port | `https://auth.itest.papaia.localhost:57143` |
| LAN address or bare host name | refused behind the bundled proxy: set `INGRESS_DOMAIN` | – |
| `no_proxy` or `--allow-direct-port-access` | `host.docker.internal` (or the app host) with a port per service; on plain-http `host.docker.internal` the interfaces only browsers reach on `localhost` | `https://host.docker.internal:8110`, `http://localhost:8120` |

`<env>` is the `--env` of the installation (`papaia-itest` gives `itest`; the default
project `papaia` has none). Browsers resolve every name below `localhost` to the loopback
address without an `/etc/hosts` entry (RFC 6761, section 6.3); Safari on macOS may not, so
use a Chromium-based browser or Firefox for a local installation. A fresh local setup
behind the bundled proxy derives Keycloak (`auth`), LibreChat (`chat`), LiteLLM (`litellm`),
LocalAI (`localai`), papaia-manager (`manager`), Mein Bereich (`me`), Qdrant (`qdrant`), oauth2-proxy (`oauth2`)
and the NPM admin UI (`npm`) this way. A port address an earlier release derived moves to
the host name; an address the operator chose is kept. The edge port follows `INGRESS_HTTPS_EXT_PORT` (443 is left out of
the URL).

With direct ports on the app host `http://host.docker.internal`, the interfaces that only
browsers reach (LibreChat, papaia-manager, LiteLLM, Qdrant and the NPM admin UI) get
`http://localhost` with their port. Keycloak serves https on `host.docker.internal`, and
HSTS covers a host name on every port: once a browser has learned it, for example from
Keycloak's admin console, a plain-http interface on the same name no longer loads. An
address an earlier release derived there (`http://host.docker.internal:8120`) moves to
`localhost` at the next `setup`, and the next `start` gives the sign-in clients the new
addresses; an address the operator chose is kept. LocalAI stays on
`host.docker.internal`: it builds every link it returns from its address, also links to
generated files that a container may fetch. While it is there, the realm sends no HSTS
([configuration.md](docs/configuration.md)).

**Certificates at the edge.** With the bundled proxy and `tls: internal` (row 3, or a setup
with switches), every proxy host `papaia-ctl` creates is served with a certificate of the
installation's edge CA; no step in Nginx Proxy Manager is needed
([ADR 0035](docs/adr/0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md),
[`docs/pki.md`](docs/pki.md#the-edge-ca)):

- The edge CA is `$PAPAIA_CONFIG_DIR/certs/edge-ca.crt`; its key `pki/edge/ca.key` and the
  certificates with their keys (`pki/edge/leaves/`) stay on the host (mode `0600`, in a
  directory no service mounts; `certs/` holds only public certificates). It is neither the platform CA of internal TLS
  nor the Keycloak CA. Distribute `edge-ca.crt` to the browsers and hosts that use the
  installation: it is name-constrained to the base domain and the app domain (locally
  `<env>.papaia.localhost` and `<env>.papaia-apps.localhost`) and cannot sign any other name.
- `setup`, `start`, `addon start` and `certs renew` issue one certificate per proxy host
  (`serverAuth` only, exactly its names, 90 days), renew it with 30 days or less left and
  remove it when the name is no longer served; `npm-provision` (part of `start`) uploads it
  to the proxy and sets it on the host. A host name outside the two domains gets no
  certificate and a warning.
- A certificate you set on a host in Nginx Proxy Manager stays, also where no edge
  certificate applies; forcing https and HSTS are
  left as you set them.
- The services that read the identity provider's configuration at its public address from
  inside their containers (the chat, LocalAI, the RAG tool server and its ingest service, the connection registry,
  the knowledge map and the work area's server) have to resolve and trust that name, which
  is a name on the edge. `setup` and `render` write the override
  `$PAPAIA_CONFIG_DIR/overrides/docker-compose.edge-reach.override.yml` for the active ones:
  a local issuer name (below `localhost`) points to the host (`extra_hosts: <name>:host-gateway`),
  and the variable each service reads its extra roots from names `certs/edge-trust.crt`, the
  platform CA and the edge CA in one file (public certificates only; the edge CA is created
  at `setup`/`start` if there is none yet). When the issuer has a public name, the file also
  holds the root certificates this host trusts, so the services keep reaching the identity
  provider after you set a certificate of a public CA on its proxy host. The chat's sign-in needs no
  `--allow-direct-port-access` for it. The edge has to answer on the host's address that
  `host-gateway` stands for: with the default `HOST_IP=0.0.0.0` it does; with `HOST_IP=127.0.0.1`
  it does on Docker Desktop but **not on Docker Engine on Linux**, where a container reaches
  only a listener on the bridge's address, not one bound to 127.0.0.1. There the services
  cannot sign in through the identity provider: bind the edge to `0.0.0.0` (`--host-ip`) or
  to the host's address. A distributed installation is not covered by the override; with
  `no_proxy` or direct port access the services use `https://host.docker.internal:<port>`
  and need none of this.
- Add-on services that sign in through the identity provider are named with the variables
  for their local CA under `local_ca_env` in the add-on's manifest. For a registered add-on
  `setup` and `render` write
  `$PAPAIA_CONFIG_DIR/overrides/addons/docker-compose.<add-on>-edge-reach.override.yml`,
  which `addon start` and `start --addons` apply with the add-on: the same name on the host
  for these services and, where such a variable names `local-ca.crt` in the mounted `certs/`
  directory of the configuration, `edge-trust.crt` beside it. A variable left empty or set to
  another file keeps its value. The file of an add-on that is no longer registered is removed.
- Check a name: `openssl s_client -connect 127.0.0.1:<edge port> -servername
  auth.<env>.papaia.localhost -CAfile "$PAPAIA_CONFIG_DIR/certs/edge-ca.crt"
  -verify_return_error`. `doctor certs` and `certs status` list the edge CA and its
  certificates.

An add-on declares its interfaces in `integration.nginx` (contract generation 12, see
[`docs/architecture.md`](docs/architecture.md)): a host key, the service, its port and
optionally `websocket` and `max_body`. The manifest never names a host. The core gives each
interface the host name `<host key>.<domain>` of the scheme above and

- with the bundled proxy (`internal_nginx`): `start` (`npm-provision`) creates or corrects a
  proxy host per interface, which clears the identity and gate headers like every host
  `papaia-ctl` creates, and attaches the proxy to the add-on's network;
- with an external proxy (`external_proxy`): `papaia-ctl proxy list` and the end of `setup`
  print the forwards to set up (below);
- without a proxy (`no_proxy`): there are no host names.

Settings in the root `.env`:

| Variable | Purpose |
|---|---|
| `INGRESS_HOST_<KEY>` | Renames the host key `<key>` (upper case, `-` as `_`), for example `INGRESS_HOST_FLOW=workflows`. One DNS label, nothing else: an address or a path is refused |
| `INGRESS_DOMAIN` | The domain of the interfaces when it differs from the one of `PAPAIA_HOST` |
| `INGRESS_APP_DOMAIN` | The second domain of the app host (host key `apps`), for example `example-apps.org`. A site of its own: neither the platform domain nor a domain inside or above it, so the platform's cookies never reach it. Locally `<env>.papaia-apps.localhost` |

The app host serves its domain and every subdomain (`*.<app domain>`). Two interfaces that
claim the same host name (also one of the core's) stop `npm-provision` and `proxy list`
with both owners named; rename one.

```bash
tools/papaia-ctl proxy list [--json] [--config-dir=PATH]
```

Prints host name → internal target for every interface of the core and the active add-ons,
with the Docker network the target is reached in and the options the forward needs
(`websocket`, `max_body`, `tls-no-verify` for Keycloak's own certificate).

### Paperless behind the proxy

Paperless takes the signed-in person from the request header `X-Papaia-Remote-User`. Whoever
can send that header to Paperless can act as anyone, so the header must never get there
except from the Paperless MCP server. The Paperless add-on puts a gate in front of Paperless
that passes a request only with a caller's secret in `X-Papaia-Gate`; the core does the
proxy's part:

- **Every proxy host clears both headers.** `npm-provision` (part of `start`) writes
  `more_clear_input_headers "X-Papaia-Remote-User" "X-Papaia-Gate";` into the proxy
  manager's `server_proxy.conf`, which it includes in every proxy host, also in hosts created
  by hand; the hosts `papaia-ctl` creates carry the same line. A `proxy_set_header ... "";`
  in a host's advanced settings does **not** do this in the proxy manager and lets the header
  through. Your own lines in `server_proxy.conf` below the managed block are kept.
- **Only the Paperless route carries the proxy's secret.** While the Paperless add-on is
  active and its `PAPERLESS_PUBLIC_URL` is a host name without a port, `npm-provision` creates
  (or corrects) its proxy host: to the gate (`paperless:8001`), the identity header cleared,
  the gate header set from a file. The value is not stored in the proxy manager's database.
- **The secret is the proxy's own.** `setup` generates it (43 characters, URL-safe) into
  `$PAPAIA_CONFIG_DIR/secrets/paperless-gate/proxy/` (directory 0700, files 0600, never in a
  `.env`); the proxy mounts that directory read-only. The MCP server has a different secret,
  so either can be revoked alone. Rotate it with `papaia-ctl secrets rotate paperless-gate/proxy`.
- **The chat service is not on the Paperless network.** For the Paperless add-on,
  `papaia-ctl` attaches only the proxy to the add-on's network; LibreChat (and any other core
  service the manifest attaches) joins `${PAPAIA_PROJECT}-paperless-front` instead, a network
  the add-on's project creates with only its MCP server on it.

With an external proxy (`external_proxy`), configure the same yourself: clear both headers
on every host, set `X-Papaia-Gate` to the content of
`$PAPAIA_CONFIG_DIR/secrets/paperless-gate/proxy/secret` only on the Paperless host, and
forward that host to the gate.

#### The Paperless gate's name list with an external identity provider

The gate admits only the people on its name list, `$PAPAIA_CONFIG_DIR/security/paperless-gate/
users.json`. With the bundled Keycloak the realm sync writes it from the people who hold a
role of the Paperless add-on. With an external identity provider (`--auth-provider=
external_oidc`) the core cannot read the provider's accounts, so you keep the names in
`$PAPAIA_CONFIG_DIR/security/paperless-gate-users.yaml`:

```yaml
format: papaia.paperless-gate-users/1
users:
  - anna
  - bert
```

A name is the user name the provider's tokens carry. `setup`, `start`, the add-on commands
and `papaia-ctl realm sync` write `users.json` from this file while an active add-on serves
`mcp-paperless`, and remove `users.json` when none does; `papaia-ctl realm sync --check`
exits 1 while the two differ, and `papaia-ctl doctor paperless_gate` reports a missing,
unreadable or stale list. The file grants access to the archive: it and the `security`
folder must belong to the owner of the configuration directory (or root) and must not be
writable by group or others; a symbolic link is refused.

**Upgrade note:** cores up to 1.12 never wrote `users.json` with an external provider, so you
may have kept it by hand. The first run after the upgrade takes its names over into
`security/paperless-gate-users.yaml` (an audit row records it, without the names) and keeps
the list as it is; from then on edit the YAML file, not `users.json`. A `users.json` the core
cannot read completely stops the run without a change: move its names into the YAML file
yourself.

### Studio app hosts at the edge

Studio apps are served from the app host (host key `apps`): on the second domain when
`INGRESS_APP_DOMAIN` names one, otherwise on `apps.<domain>` and its subdomains. Without a
second domain the apps share the site of the platform, and `SameSite` no longer keeps a
browser from sending the platform's cookies with a request an app makes. Two controls of the
core make up for that, in both modes:

- **The edge refuses writes from the app hosts.** Every proxy host of the bundled proxy
  refuses a request whose method is not `GET`, `HEAD` or `OPTIONS` when its `Origin` is an
  app host: `apps.<domain>`, the app domain, or a host below one of them, with any scheme and
  port. The answer is `403` with `X-Papaia-Error: app_origin_refused` and
  `X-Papaia-Correlation-Id`. `npm-provision` (part of `start`) writes the rule as managed
  blocks into the proxy manager's `http_top.conf` and `server_proxy.conf`, so hosts created
  by hand are covered too; the proxy's configuration is tested before the reload, and a
  configuration it refuses is rolled back (`npm-provision` then exits 1). Your own lines in
  both files below the managed blocks are kept. `Origin: null` is not refused at the edge:
  browsers also send it after redirects across sites. Studio's gateway refuses it, and the
  app frame's content security policy allows no request at all.
- **Each refusal is audited.** One line in the shape of `papaia.audit/1` per refusal in
  `$PAPAIA_CONFIG_DIR/infra/nginx/nginx-data/logs/papaia-audit.log`: `writer`
  `papaia-edge`, `event` `protected_host_denied`, `operation` `edge.write`, `result`
  `denied`, `error_code` `app_origin_refused`, the refused host as `object_ref`, the proxy's
  request id (the `X-Papaia-Correlation-Id` of the answer) as `correlation_id`. No person,
  origin value, path or body is written. Times are UTC; do not set `TZ` for the proxy
  (`doctor edge_app_origin` warns about lines without a UTC time).
- **Platform cookies never reach an app host.** Neither the identity provider nor the
  forward-auth proxies set a cookie with a `Domain` attribute, and no session cookie of a
  core module has one. Only the frame cookies `pk_ui` (language, appearance) and
  `pk_sidebar`, which name no person and hold no secret, may be set for the common parent
  domain of the modules (`PAPAIA_COOKIE_DOMAIN`,
  [`docs/configuration.md`](docs/configuration.md)); while the apps share the platform's site
  they are host-only as well. [`doctor
  edge_app_origin`](#doctor) reads the cookies an anonymous browser gets from every
  platform host (following the redirects to the sign-in on the installation's hosts) and
  fails for one whose `Domain` covers an app host.

With an external proxy (`external_proxy`), configure the same refusal yourself on every
platform host; `doctor edge_app_origin` reminds you of it.

### Add-ons

An add-on is a self-contained directory — usually its own repository — holding:

- `papaia-app.yaml`, the manifest;
- its own `docker-compose.yml`, on its **own isolated bridge network**;
- an `.env.example`;
- an `integration/` tree with the fragments it contributes to the core.

The manifest declares every seam in machine-readable form, so integrating an add-on requires
**no edits to the core**:

| Seam | Mechanism |
|---|---|
| Network | The add-on declares its bridge network and which core containers must attach; `papaia-ctl` writes the Compose override. Since contract generation 16 it may also declare internal networks that only LiteLLM joins (`networks.isolated`, see [docs/isolated-networks.md](docs/isolated-networks.md)); since generation 17 a service may join the network another add-on offers through an `exposes` entry instead of that add-on's app network (`networks.join_addons[].network`, see [docs/offered-networks.md](docs/offered-networks.md)) |
| OIDC | Keycloak clients and protocol mappers registered additively; since contract generation 18 the realm sync sets the sign-in addresses of the add-on's own clients from `client_addresses` (exact paths on its own interface, see [docs/client-addresses.md](docs/client-addresses.md)) |
| LibreChat / MCP | `mcpServers` and `allowedDomains` fragments merged at render time |
| Ingress | `integration.nginx`: since contract generation 12 a list of interfaces the core gives host names and proxy hosts (see [Host names and add-on interfaces](#host-names-and-add-on-interfaces)); before, a Nginx Proxy Manager fragment merged at render time (optional) |
| TLS trust | The add-on lists env vars that point at the bundled CA cert (`local_ca_env`); `papaia-ctl` clears them via a generated override when an external OIDC issuer is used |

Add-ons are registered explicitly by path — there is no auto-discovery:

```bash
tools/papaia-ctl addon install paperless --path=../papaia-addons/paperless
# fill in the CHANGE_ME values in $PAPAIA_CONFIG_DIR/addons/paperless/.env
# register the Keycloak clients printed by the checklist
tools/papaia-ctl addon start paperless
tools/papaia-ctl start                    # re-render the core with the new fragments
```

The reference add-on is **Paperless-ngx**: document management with native OIDC, plus an
OIDC/RBAC MCP server that lets LibreChat query a user's documents under that user's own
permissions — no shared admin credentials. It is one of the first-party add-ons Fidonis
maintains and version-pins against the `ADDON_API` contract, so a Core upgrade cannot
silently break it.

Because the contract is the only integration point, an add-on you write yourself is
indistinguishable from one Fidonis ships. There is no privileged path, and nothing in the
Core needs to know your add-on exists.

---

## Advanced configuration

### External Keycloak / external OIDC

When your organisation already runs an identity provider, papAIa can use it instead of the
bundled Keycloak. The bundled Keycloak and its database are then excluded from the stack.

**1. Point setup at the external issuer**

```bash
tools/papaia-ctl setup \
  --auth-provider=external_oidc \
  --oidc-issuer=https://keycloak.example.com/realms/your-realm
```

`--oidc-issuer` is mandatory the first time you switch, if you are running non-interactively.
`setup` derives all OIDC endpoints from the issuer URL (RFC 8414 layout), drops the `keycloak`
profile, and clears `SSL_CERT_FILE` for oauth2-proxy, LocalAI, papaia-manager, the RAG
services and the knowledge map so they validate the issuer against the system CA bundle
instead of the bundled self-signed CA. LiteLLM builds its own bundle from the public roots
and adds `certs/local-ca.crt` only when that file exists.

Client secrets cannot be generated for an issuer papAIa does not control, so each one is
written as the literal placeholder `REPLACE_WITH_VALID_SECRET`. `setup` prints the full list.

**2. Create a confidential OIDC client per service**

| Client ID | PKCE | Redirect URI | Secret lands in |
|---|---|---|---|
| `librechat` | required | `{LIBRECHAT_HOST}/oauth/openid/callback` | `OPENID_CLIENT_SECRET` in `src/ai/librechat/.env` |
| `litellm` | — | `*` | `GENERIC_CLIENT_SECRET` in `src/ai/litellm/.env` |
| `oauth2-proxy` | — | `*` | `OAUTH2_PROXY_CLIENT_SECRET` in `src/infra/oauth2-proxy/.env` |
| `localai` | — | `{LOCALAI_PUBLIC_URL}/api/auth/oidc/callback` | `LOCALAI_OIDC_CLIENT_SECRET` in `src/ai/localai/.env` |

Every client needs a **realm-roles protocol mapper** that puts the user's roles into the token
under the claim name `roles` — multivalued, type String, included in the ID token, the access
token, and userinfo. The claim names papAIa reads are configurable:

```env
OIDC_ROLE_CLAIM=roles
OIDC_USERNAME_CLAIM=preferred_username
OIDC_EMAIL_CLAIM=email
```

**3. Write the secrets into the config directory**

Copy each client secret from the identity provider into the matching `.env` file under
`$PAPAIA_CONFIG_DIR`, replacing `REPLACE_WITH_VALID_SECRET`. Then:

```bash
tools/papaia-ctl start
```

**4. Restrict LocalAI to a role (optional)**

Create the realm role `localai-access` and a custom browser flow on the `localai` client — a
CONDITIONAL sub-flow with a *Condition – User Role* authenticator negating `localai-access`,
followed by *Deny Access*. Assign the role to the users who should be allowed in.

Configuring a non-Keycloak provider (Entra ID, Authentik, Okta, Auth0) works the same way; only
the issuer URL layout differs. See
[`src/infra/keycloak/README.md`](src/infra/keycloak/README.md) for the per-provider issuer
patterns and the step-by-step browser-flow configuration.

### External reverse proxy

If the host already terminates TLS — or already runs something on ports 80/443 — exclude the
bundled Nginx Proxy Manager:

```bash
tools/papaia-ctl setup --reverse-proxy-provider=external_proxy \
  --app-host=https://chat.example.com \
  --auth-host=https://auth.example.com
```

This drops the `nginx` profile, so there is no port conflict. `setup` auto-detects this case
when `--app-host` is HTTPS; pass the flag explicitly to be sure.

No core service publishes a port for your proxy. `papaia-ctl proxy list` lists every public
URL with its internal target (`--json` for a machine-readable list); `setup` prints the same
list at its end. A target is a service name and port inside a Docker network on this host
(the column `NETWORK`), for example `keycloak:8443` (HTTPS) and `librechat:3080` on
`papaia-net`:

- **Proxy on the same host:** attach the proxy container to that network
  (`docker network connect papaia-net <proxy>`) and forward to the target by name.
- **Proxy on another host:** do not choose `external_proxy`; keep the bundled proxy
  (`internal_nginx`) as the edge and let your proxy forward every host name to it
  (`HOST_IP:INGRESS_HTTPS_EXT_PORT`) with the original `Host` header. There is no port per
  service to forward to, and direct port access is no way back to one: `setup` refuses it
  while `me-web`, a module with a header identity or a module with delegation is part of
  the installation, and it would publish the services as `<host>:<port>` without TLS
  instead of under the host names your proxy serves. An installation that used the ports
  of an earlier release (every core host answers 502 after the 1.10 upgrade) moves to the
  edge in these steps:

  1. List the names the proxy has to serve: `tools/papaia-ctl hostnames` (or
     `tools/papaia-ctl proxy list` for the names with their targets).
  2. Switch the installation: `tools/papaia-ctl setup --reverse-proxy-provider=internal_nginx`
     with the same `--app-host` and `--auth-host` as before, so the public URLs stay the
     ones your proxy serves. The edge listens on `HOST_IP` (`INGRESS_HOST_IP` for the edge
     alone) on `INGRESS_HTTP_EXT_PORT` and `INGRESS_HTTPS_EXT_PORT` (80 and 443): the
     address must be one the other host reaches, so not `127.0.0.1`.
  3. Start it: `tools/papaia-ctl start --addons`. Check one name against the edge from the
     other host with `openssl s_client -connect <HOST_IP>:443 -servername auth.<domain>`.
  4. On the other proxy, forward every name of step 1 to `https://<HOST_IP>:443` (the
     value of `INGRESS_HTTPS_EXT_PORT`): keep the original `Host` header (and send it as
     the server name to the upstream), set `X-Forwarded-For`, `X-Forwarded-Proto` and
     `X-Forwarded-Host`, and pass WebSocket upgrades (LibreChat). The edge serves a
     certificate of its own CA: trust `$PAPAIA_CONFIG_DIR/certs/edge-ca.crt` on that hop,
     or skip the verification there. Your proxy keeps the public certificate. The edge
     answers `/admin` of the Keycloak host with 403 itself.
  5. Remove the forwards to `HOST_IP:<service>_EXT_PORT`; no core service listens there
     any more. `tools/papaia-ctl doctor` checks the rest.

  Do this before the upgrade from a release that published the ports; nothing stops that
  upgrade. The first phase of an upgrade is the installed release's: a release older than
  1.10 has no preflight for the proxy and refuses `--external-proxy-checked` as an unknown
  option. Where the first phase has the preflight, `upgrade` stops before the stack is backed
  up or stopped: it names the installation (`REVERSE_PROXY_PROVIDER=external_proxy` across
  the 1.10 line) and the `*_EXT_PORT` values set. Run it again with
  `--external-proxy-checked` once the proxy no longer uses the ports, or to upgrade first
  and move the proxy right after (the core hosts answer 502 in between).

Do not route `/admin` of the Keycloak host: the admin API stays on the stack network. Include
the app host's second domain with its subdomains.

The forward-auth proxy (`oauth2-proxy:4180`) signs in under a host name of its own, without a
port: `setup` derives `OAUTH2_PROXY_PUBLIC_URL` as `oauth2.<domain>` (with
`--app-host=https://chat.example.com` that is `https://oauth2.chat.example.com`, with
`INGRESS_DOMAIN=example.com` it is `https://oauth2.example.com`) and sets oauth2-proxy's
callback and its Keycloak redirect URI from it. Serve that host name on your proxy. To use
another URL, set `OAUTH2_PROXY_PUBLIC_URL` in the root `.env`; `setup` keeps a value you chose.
An app host without a domain (an IP address) needs one of the two, otherwise `setup` stops
with a message that names them.

Keycloak terminates TLS itself, on port 8443 inside the container, using the self-signed
certificate `papaia-ctl` generated. Its plain-HTTP listener is never published. **Your proxy
must therefore speak HTTPS to Keycloak and skip certificate verification on that hop** — a
plain-HTTP `proxy_pass` to `keycloak:8443` will fail.

Keycloak runs with `KC_PROXY_HEADERS=xforwarded`, so the `X-Forwarded-*` headers are
mandatory. Without them Keycloak treats the request as plain HTTP, drops the `Secure` flag
from its cookies, and cross-origin OIDC POSTs silently lose their state.

#### Caddy

```caddy
auth.example.com {
    @admin path /admin /admin/*
    respond @admin 403
    reverse_proxy https://keycloak:8443 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}

chat.example.com {
    reverse_proxy librechat:3080
}
```

Caddy runs on the same host and is attached to `papaia-net`; it sets `X-Forwarded-*` on its
own.

#### nginx

```nginx
server {
    listen 443 ssl;
    server_name auth.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location ~ ^/admin(/|$) { return 403; }   # the admin API stays on the stack network

    location / {
        proxy_pass              https://keycloak:8443;
        proxy_ssl_verify        off;          # Keycloak serves a self-signed certificate
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}

server {
    listen 443 ssl;
    server_name chat.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass              http://librechat:3080;
        proxy_http_version      1.1;
        proxy_set_header Upgrade           $http_upgrade;   # LibreChat uses WebSockets
        proxy_set_header Connection        "upgrade";
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}
```

**Related settings**

- The nginx container resolves `keycloak` and `librechat` only while it is attached to
  `papaia-net`.
- `OAUTH2_PROXY_COOKIE_SECURE` must match the scheme of `PAPAIA_HOST`: `true` for HTTPS,
  `false` for plain HTTP. Browsers ignore `Secure` cookies over HTTP, so a mismatch breaks
  login without an obvious error.
- `--reverse-proxy-provider=no_proxy` runs the stack with no proxy and no TLS at all and
  publishes the core ports through the generated direct-ports override. `setup` asks for
  confirmation and refuses it while a protected add-on is active
  ([Published ports](#published-ports)). Development only.

### Mein Bereich (`me`)

Mein Bereich is the page where every person sees and changes their own settings of the
installation's modules. Next to it runs the preference store `prefs`, which several modules
read: notification channel, fallback channel and quiet hours, language, appearance and time
zone. The profile has three services, `me-web`, `prefs` and `prefs-db`; `me-web` and `prefs`
run from one pinned image of `papaia-me` ([ADR 0020](docs/adr/0020-mein-bereich-and-the-preference-store-as-core-profile.md)).
No service of the profile publishes a host port.

**Always on.** Mein Bereich is a mandatory component: every `setup` adds `me` to
`COMPOSE_PROFILES` in the root `.env` of the config directory and derives the address, and an
interactive `setup` asks nothing about it. An installation that was set up without it gets it
with its next `setup` or [`upgrade`](#upgrade). `setup --no-me` is refused, and so are
deleting its settings or its data (`module-purge --module=me`, `stop --volumes
--profiles=me`). Two cases where earlier releases left it off now have it on:

- Mail relay on, but no https address of Mein Bereich (plain http, `no_proxy`): `prefs` gets
  the relay without the link to the page "Benachrichtigungen" (`PREFS_NOTIFICATIONS_URL`
  empty), so it starts with the mail channel off and reports `no_address`. The chat window
  channel works as before.
- External identity provider: `setup`, `start` and the add-on commands write the allow-list
  of the preference service from the confirmed pairings (see **Sign-in and exchange rights** below). Mein Bereich links the
  account page of the provider (`ME_ACCOUNT_URL`); when the issuer is no Keycloak realm,
  `setup` warns until you name it:

```bash
tools/papaia-ctl setup --me-account-url=https://login.example.org/profile
```

It seeds `infra/me/.env` in the config directory and fills its generated values
(`ME_OIDC_CLIENT_SECRET`, `ME_SESSION_SECRET`, `PREFS_DB_PASSWORD`); do not edit them by hand. The
database password reaches `prefs` and `prefs-db` as a secret file, never as a variable. The other
settings, such as `ME_DEFAULT_LANG` or `PREFS_DEFAULT_TIME_ZONE`, are listed under
[Mein Bereich variables](docs/configuration.md#mein-bereich-variables). `prefs` delivers one
audit row per write to `papaia-audit`, so keep the `audit` profile on (it is in the default list).
In a [distributed installation](#distributed-installations) the profile runs on the controller.

**Address.** Browsers open `me-web` at `ME_PUBLIC_URL`. `setup` derives it as `me.<domain>`
with the scheme of [Host names and add-on interfaces](#host-names-and-add-on-interfaces), for
example `https://me.example.org`; an address you set yourself in the root `.env` is kept.

- Bundled proxy (`internal_nginx`): `start` creates the proxy host `me.<domain>`.
- External proxy (`external_proxy`): set up the forward that `tools/papaia-ctl proxy list`
  prints for `me` (target `me-web`, port 8000).
- `no_proxy` or `--allow-direct-port-access`: nothing is derived and `me-web` has no address,
  because it never publishes a port.

Add-ons reach the store `prefs` after they list it under `networks.attach` (add-on contract
generation 8, see [`docs/architecture.md`](docs/architecture.md)); `prefs-db` is never attachable.

**On disk.** The volume `prefs-pgdata` holds every person's saved preferences,
`infra/me/.env` in the config directory its generated values, and the root `.env` its
`ME_PUBLIC_URL`. Keep the `.env` as long as you keep the volume: the database was created with
its `PREFS_DB_PASSWORD`. papaia-manager's Modules tab shows Mein Bereich as always on, with no
switch and no delete. An installation whose stored profiles still lack `me` (set up with 1.10,
not yet set up again) runs a connection registry without it: `papaia-me` is no person client
there, and the pairing `papaia-me` -> `papaia-connect` stays inactive until the next `setup`.

**Upgrade.** The image of `me-web` and `prefs` is pinned in `src/infra/me/docker-compose.yml`, so
[`upgrade`](#upgrade) changes it together with the core in stage 2 (`core`) and starts the new
image on the same volume. Stage 3 `me` only applies to an installation that still runs Me as an
add-on; for the profile the plan lists it as `absent`, and no add-on checkout is needed. The
restore point R0 of the upgrade holds `prefs-pgdata`, so [`rollback`](#rollback) brings the
preferences back with the core.

**Backup and restore.** [`backup`](#backup) archives `prefs-pgdata`, encrypted like every core
volume, under the module `me`. `me-web` keeps no state of its own. To bring back the preferences
alone from a backup of the whole installation:

```bash
tools/papaia-ctl restore --restore-point=ID --only=module:me
```

Only the profile `me` is taken down and started again; everything else keeps serving. A
backup made with `backup --only=module:me` is restored with `restore-scoped --only=module:me`.

**Sign-in and exchange rights.** While the profile is on, `start` creates the sign-in client
`papaia-me` in the realm with the generated `ME_OIDC_CLIENT_SECRET`, and the realm sync manages it
together with the bearer client of the audience `papaia-prefs` and the role `prefs-read`
(declared in `src/infra/me/exposes.yaml`; with the profile off, none of them is planned). The
client redirects only to `<ME_PUBLIC_URL>/auth/callback`. With an external identity provider
(`--auth-provider=external_oidc`) you create these in the provider: `setup` lists them in its
manual steps and leaves a placeholder in `ME_OIDC_CLIENT_SECRET` until you paste the client's
secret there; the token exchange of each client on the allow-list to `papaia-prefs` is set up
there as well. Mein Bereich may write to `prefs` only
after its pairing is confirmed and, as a write pairing, approved. While `approvals.four_eyes` is
`off` (the default) confirming the list approves it as well (`prefs` serves data class
`personal`); with `approvals.four_eyes on` a second host account approves it:

```bash
tools/papaia-ctl pairing list                                   # shows the list and its sha256
tools/papaia-ctl pairing confirm --approve-pairings=<sha256>    # four eyes off: approved alone
# four eyes on: papaia-me -> papaia-prefs waits; as another host account than the one that confirmed:
tools/papaia-ctl pairing approve --client=papaia-me --audience=papaia-prefs --effects=rw
tools/papaia-ctl start                                          # the realm sync assigns it
```

The realm sync then writes the `azp` allow-list of `prefs`,
`security/azp/azp-allowlist.json` in the config directory: the clients of the confirmed pairings
with `papaia-prefs` and their effects, the manager (`papaia-manager`, effect read, see below) and
the service accounts that declare the audience `papaia-prefs` (effect read, never more: a service
account does not write preferences), nothing else, replaced in one step; `prefs` re-reads it and
refuses every token while it is missing. A pairing that waits for approval is not on it. With
an external identity provider there is no realm to compare: `setup`, `start` and the add-on
commands write the list from the confirmed pairings with `papaia-prefs` whose two sides are
installed, so the list is the second lock behind the exchange right in the provider, not proof
that the exchange works. The manual steps that `setup` prints name the token exchange to allow
for each confirmed pairing. The
exchange right of Mein Bereich at the audit service (`papaia-me` -> `papaia-audit`, effect `x`,
for a person's own read tickets) is set by the realm sync itself while the `audit` profile is
on, like the manager's.

**The manager and the preferences.** While the profile `me` runs, the realm sync also pairs the
manager with `papaia-prefs` itself (effect `r`; `pairings.yaml` may still name the pair): the
client `papaia-manager` gets the optional scope `aud-papaia-prefs` and `prefs` releases it with
the effect read, so the manager renders its pages in the language and appearance a person chose
in Mein Bereich. The manager's footer and account menu change them through the same exchange,
which is a write: that effect is a pairing like Mein Bereich's, approved with the list while
`approvals.four_eyes` is `off` and otherwise by a second host account (`pairing approve
--client=papaia-manager --audience=papaia-prefs --effects=rw`), and joins the read on the list. Until then the manager only reads, and a
change from its menus is refused.

**Connection registry.** With the profile [`connect`](#connection-registry-connect)
on as well, Mein Bereich lists a person's accounts, mandates and uses at the registry and lets
her end a mandate, always for the person of the token. The core wires the two profiles only
while both are on:

- the platform PKI issues `me-web` a client certificate next to its server certificate
  (`pki/core/me-web/client.crt` in the config directory, readable by uid 10001 only); the
  registry asks every caller for one;
- `start` writes the override `overrides/docker-compose.me-connect.override.yml`: `me-web`,
  and no other service of the profile, joins `papaia-connect-net` and gets the certificate's
  directory read-only with the paths `ME_CONNECT_CA_FILE`, `ME_CONNECT_CERT_FILE` and
  `ME_CONNECT_KEY_FILE`; the registry gets `papaia-me` added to the
  `CONNECT_PERSON_CLIENTS` you set (your value is kept, and `papaia-me` is taken out again
  when `me` is off);
- Me gets a token for the registry only through the pairing `papaia-me` -> `papaia-connect`
  with the effects `r` (list accounts, mandates and uses) and `d` (end a mandate). It is part of
  the bill of materials; while `approvals.four_eyes` is `off` confirming the list approves it,
  while it is `on` it waits for a second host account (ADR 0047):

```bash
tools/papaia-ctl pairing list                                   # shows the list and its sha256
tools/papaia-ctl pairing confirm --approve-pairings=<sha256>    # four eyes on: papaia-me -> papaia-connect waits
# as another host account than the one that confirmed (only with approvals.four_eyes on):
tools/papaia-ctl pairing approve --client=papaia-me --audience=papaia-connect --effects=rd
tools/papaia-ctl start                                          # the realm sync assigns aud-papaia-connect
```

The pairing holds exactly `r` and `d`: the realm sync refuses a `pairings.yaml` that gives
`papaia-me` more or fewer effects on `papaia-connect`, so a second host account always
approves it. Until the approval, Me shows no registry data. Me calls only the routes that list
accounts, mandates and uses and the one that ends a mandate. The registry itself does not yet
limit a person client to these operations: it accepts a `papaia-me` token like the person's
own, so a per-client operation limit at the registry is still open.

**Module list.** `setup` and `start` write the module list of Mein Bereich,
`personal-settings/registry.yaml` in the config directory, from the `personal_settings:`
section of every active add-on whose section names the add-on itself, and of every core profile
that is on and ships one (`personal-settings.yaml` next to its `exposes.yaml`; today the
[workplace](#workplace-work)). An inactive add-on and a profile that is off have no entry, and
`me-web` checks every entry again against the contract. It reads the list again when it
changes, without a restart. For an add-on whose personal area is served over
`https`, `personal-settings/module-ca/<module>.pem` holds the CA certificate the platform PKI
issued that service with: the `endpoint` of a declaration of contract 1, the `address` of the
`exposes` entry of kind `me` that a declaration of contract 2 names (contract generation 26,
`requires.addon_api: [26]`; the `endpoint` of a contract-2 declaration is not read). The
add-on asks for the certificate of that service in its `pki:` block, and the render warns
when it does not. The copy follows every run of the platform PKI (`setup`, `start`,
`addon start`, `addon upgrade`, `addon rollback`, `pki renew`), so the CA of an add-on is in
place after its first `addon start`. `me-web` reads a module's CA when it first calls the
module; on one host these commands, `keycloak-role-sync` and `realm sync` restart a running
`me-web` that started before a module CA changed. Only `me-web` mounts the folder, read-only;
it holds no secret.

### Workplace (`work`)

The workplace papaia-work is where persons work with the installation: conversations with the
model, analyses of tables, mail, and the tools of the installed modules in one place. The
profile has three services: `work-web` (the interface, the kit's files), `papaia-work-bff`
(sign-in, conversations, tools, the model calls) and `work-db` (its PostgreSQL). The first two
run from pinned images of `papaia-work`. No service of the profile publishes a host port.

**Always on.** Like Mein Bereich, the workplace is a mandatory component: every `setup` adds
`work` to `COMPOSE_PROFILES` and derives the address, and asks nothing about it. An installation
of an earlier release gets it with its next `setup` or [`upgrade`](#upgrade). Its settings and
its data are never deleted (`module-purge --module=work`, `stop --volumes --profiles=work` are
refused). `setup` seeds `infra/work/.env` in the config directory and fills its generated
values; do not edit them by hand. The other settings are listed under
[Workplace variables](docs/configuration.md#workplace-variables). In a
[distributed installation](#distributed-installations) the profile runs on the controller.

**Address.** Browsers open `work-web` at `WORK_PUBLIC_URL`, which `setup` derives as
`work.<domain>`, for example `https://work.example.org`; an address you set yourself is kept.

- Bundled proxy (`internal_nginx`): `start` creates the proxy host `work.<domain>`.
- External proxy (`external_proxy`): set up the forward that `tools/papaia-ctl proxy list`
  prints for `work` (target `work-web`, port 8080; under the security profile `kritis`
  `https://work-web:8080`, checked against the platform CA, marked `tls-platform-ca`).
- `no_proxy` or `--allow-direct-port-access`: nothing is derived and the workplace has no
  address. The platform catalog then leaves it out of the module switcher, with a note.

**Sign-in.** While the profile is on, `start` creates the sign-in client `papaia-work` with the
roles `work-user` (sign in, hold conversations) and `work-admin` (approve MCP servers and their
tools). Assign `work-user` to the persons who use the workplace. The realm sync gives the client
exactly its callback `<WORK_PUBLIC_URL>/auth/callback`, the kit's page and the start page after
the sign-out, and the back-channel logout `http://papaia-work-bff:8000/auth/backchannel-logout`,
so a sign-out in any module ends the workplace's session at once. With an external identity
provider you create the client and its roles in the provider.

**TLS under `kritis`.** Under the security profile `kritis` `papaia-work-bff` and `work-web`
listen with server certificates of the platform PKI (`src/infra/work/pki.yaml`), `work-web`
forwards to `https://papaia-work-bff:8000`, Mein Bereich calls the workplace's settings over
https, and the back-channel logout goes through the proxy at
`<WORK_PUBLIC_URL>/auth/backchannel-logout` ([pki.md](docs/pki.md#tls-to-the-module-services)).

**Models.** The workplace calls models with a key of its own, never with the gateway's master
key: `start` issues it for the aliases its declaration needs (`papaia-chat`,
`src/infra/work/exposes.yaml`) and starts `papaia-work-bff` again when it
changes, so the gateway's class guard judges every call
([ADR 0031](docs/adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)).

**Tools of the modules.** An add-on offers its MCP servers to the workplace by attaching
`papaia-work-bff` (`networks.attach`); the workplace finds them in the platform catalog.
`work-db` is never attachable. Persons with `work-admin` approve each server and its tools.

**Mein Bereich.** The workplace's personal settings appear in Mein Bereich through its module
API (audience `papaia-work-me`). Under "Meine Daten" persons see their own conversations,
analyses and mailboxes, export them and delete them themselves
(`src/infra/work/personal-settings.yaml`, the workplace's own declaration); `papaia-ctl person`
does not cover the workplace yet. Mein Bereich may read, write and delete them only through the
pairing `papaia-me` -> `papaia-work-me`, which the bill of materials names; `start` writes the
azp allow-list of the audience to `security/addon-azp/papaia-work-me/`.

**Language and appearance.** From papaia-work 0.3.0 the workplace takes a person's language,
appearance and time zone from `prefs` of [Mein Bereich](#mein-bereich-me), like the manager,
with the person's token exchanged for `papaia-prefs` (pairing `papaia-work` ->
`papaia-prefs`). Reading needs the effect `r`; the forms of its footer and account menu
write, which needs `w` as well: a write pairing, approved by the account that asks for it
while `approvals.four_eyes` is `off`, otherwise by a second host account. Without the write
they answer "not set up", and while `prefs` cannot be read the workplace shows the values it
keeps itself. A bill of materials that lists the pair with other effects than `pairings.yaml`
holds (for example `rw` after an installation that confirmed `r`) leaves the recorded
pairing as it is; `pairing list` shows it as `confirmed with r`, and you give it the new
effects yourself:

```bash
tools/papaia-ctl pairing revoke  --client=papaia-work --audience=papaia-prefs
tools/papaia-ctl pairing approve --client=papaia-work --audience=papaia-prefs --effects=rw
# only with approvals.four_eyes on, as another host account:
tools/papaia-ctl pairing approve --client=papaia-work --audience=papaia-prefs
tools/papaia-ctl start                                          # the realm sync assigns it
```

Between the revoke and the approval the workplace reads nothing at `prefs`.

**On disk, backup and upgrade.** The volume `work-pgdata` holds the conversations, analyses and
the encrypted mail and tool credentials; `infra/work/.env` its generated values. Keep the `.env`
as long as you keep the volume. [`backup`](#backup) archives `work-pgdata` under the module
`work` (`restore --only=module:work` brings it back alone). The images are pinned in
`src/infra/work/docker-compose.yml`, so [`upgrade`](#upgrade) changes them with the core in
stage 2.

### Connection registry (`connect`)

The connection registry is the one store for the saved credentials of mail, calendar and
database accounts: a person adds an account once, a module that may use it receives it sealed
for one call and never keeps a copy, and every use is audited. The profile has three services:
`connect` (the registry), `connect-migrate` (a one-shot container that applies the
database migrations as the owner of the schema) and `connect-db`. None publishes a host
port. See [ADR 0021](docs/adr/0021-connection-registry-as-a-core-profile.md).

**Enable.** The profile is off on a fresh install. Switch it on with `setup` and start:

```bash
tools/papaia-ctl setup --connect
tools/papaia-ctl start
```

An interactive `setup` asks for it (default off); the answer is kept on later runs and during an
upgrade. When the profile is on, `setup` adds `connect` to `COMPOSE_PROFILES` and generates
the two database passwords once (`CONNECT_OWNER_DB_PASSWORD`,
`CONNECT_SERVICE_DB_PASSWORD` in `infra/connect/.env` of the config directory; do not
edit them by hand). It also requests the registry's server certificate from the platform PKI and
plans the realm role `connect-admin` (part of `papaia-admin`) and the bearer client
`papaia-connect`. The clients whose tokens the registry accepts (`CONNECT_PERSON_CLIENTS`,
`CONNECT_SERVICE_CLIENTS`, `CONNECT_DELEGATE_CLIENTS`) are empty in the core; a module
that uses the registry names its entries, and `papaia-me` is added to the person clients while
the profile `me` is on, `papaia-manager` while the profile `manager` is on. Every setting is listed under
[Connection registry variables](docs/configuration.md#connection-registry-variables). The
registry sends its journal to `papaia-audit`, so keep the `audit` profile on. In a
[distributed installation](#distributed-installations) the profile runs on the controller.

**Address.** The registry has no browser address and no administration page of its own. It
answers at `https://connect:8080` with TLS 1.3 and, by default, mutual TLS: every caller
needs a client certificate of the platform CA (`CONNECT_TLS_CLIENT_CA`). Only its declared
consumers reach it: `me-web` and `papaia-manager` on `papaia-connect-net`, and add-ons that
list `connect` under `networks.attach`. It is not on `papaia-net`. It is the source
`papaia-connect` of the [single exit](docs/egress.md#the-connection-registry): an empty allow
list, and `login.microsoftonline.com:443` only with `CONNECT_M365_PERSONS=direct`, a switch only
the core reads. Until a registry release that reads its signing keys at an internal address and
uses the proxy on purpose is pinned, the registry's network stays routed and the list limits
nothing. `me-web` joins `papaia-connect-net` only while the profile `me` runs on the same host,
and calls with its own client certificate of the platform CA (see
[Mein Bereich](#mein-bereich-me), "Connection registry"); the same holds for `papaia-manager`
with the profile `manager`. Clearing
`CONNECT_TLS_CLIENT_CA` allows one-sided TLS, which the security profile `kritis` refuses.

**Accounts of services.** A person with the role `connect-admin` manages the accounts that
services own, such as the source credentials of the ingester, in the manager (papaia-manager
1.14.1 and later). The manager gets a token for the registry only through the pairing
`papaia-manager` -> `papaia-connect` with exactly the effects `r`, `w` and `d`. It is part of the
bill of materials from suite 1.16.1 on; while `approvals.four_eyes` is `on` it waits for a second
host account:

```bash
sudo tools/papaia-ctl pairing approve --client=papaia-manager --audience=papaia-connect --effects=rwd
tools/papaia-ctl start                                          # as the owner of the config directory
```

**Disable.** Switch the profile off and remove its containers:

```bash
tools/papaia-ctl setup --no-connect
tools/papaia-ctl stop --clean-up --profiles=connect
```

What stays on disk: the volumes `connect-db` (the accounts and the journal of uses) and
`connect-keys` (the master key), and `infra/connect/.env` with both database passwords.
Keep the `.env` as long as you keep the volumes: the database logins were created with these
passwords, and a new value locks the registry out of its own database. The realm keeps the role
`connect-admin` and the client `papaia-connect` until you remove them. To delete every
stored credential as well, add `--volumes`:

```bash
tools/papaia-ctl stop --clean-up --profiles=connect --volumes
```

This removes both volumes and cannot be undone except from a backup.

**Upgrade.** The registry's image is pinned in `src/infra/connect/docker-compose.yml`, so
[`upgrade`](#upgrade) changes it together with the core in stage 2 (`core`); there is no stage
of its own. At every start `connect-migrate` applies the pending migrations before the
registry starts. The restore point R0 of the upgrade holds both volumes, so
[`rollback`](#rollback) brings the database and its keys back together.

**Backup and restore.** [`backup`](#backup) archives `connect-db` and `connect-keys`,
each encrypted like every core volume, under the module `connect`. A database without its
keys cannot be read, so they are restored together:

```bash
tools/papaia-ctl restore --restore-point=ID --only=module:connect
```

A backup made with `backup --only=module:connect` is restored with
`restore-scoped --only=module:connect`. `tools/papaia-ctl secrets rotate connect/credentials`
makes a new master key active and seals every stored credential again (see
[`secrets rotate`](#secrets-rotate)); take a new backup after it. With `CONNECT_KEY_PROVIDER`
set to `openbao` or `pkcs11` (required under `kritis`) the master key lives outside the volume,
and that key store needs its own backup.

### RAG system

The `rag` profile adds a retrieval stack next to LibreChat: [Qdrant](https://qdrant.tech) as the
vector database, `qdrant-mcp-rbac` as an OIDC- and role-aware MCP server in front of it, and
`qdrant-ingest`, which pulls documents from S3, WebDAV, SFTP, SMB, FTP, Google Drive, Azure Blob,
HTTP or a local directory into Qdrant on a schedule (Apache Tika extracts the text). It is not
LibreChat's built-in file search; `librechat-ragapi` and `librechat-vectordb` belong to the
`librechat` profile and both can run together.

| Service | Port | Reachable from |
|---|---|---|
| `qdrant` | 6333 | `qdrant.<domain>` through the edge, and `papaia-net`. REST and the dashboard under `/dashboard`; every request needs the api-key. With direct port access published on `127.0.0.1:QDRANT_EXT_PORT`. |
| `qdrant-mcp` | 8000 | `papaia-net` only. LibreChat calls it with the signed-in user's token. |
| `qdrant-ingest` | 8300 | `papaia-net` (papaia-manager) and `papaia-rag-extract-net` (its text extractors). REST under `/v1` (static token) and MCP under `/mcp`; it has no web interface. With direct port access published on `127.0.0.1:QDRANT_INGEST_EXT_PORT`. |
| `qdrant-ingest-tika` | 9998 | `papaia-rag-extract-net` only: an internal network with the ingester as the one peer and no route out of the host. |
| `qdrant-ingest-docling` | 5001 | Profile `rag-docling` only (`setup --rag-docling`). `papaia-rag-extract-net` only, read-only root file system, scratch in memory, no callbacks, remote services or plugins. Used by the pinned ingester 1.4.0 for jobs with `extraction.engine: docling`. |

**Enable it** with `papaia-ctl setup`: the wizard asks whether to install the RAG system and, on
yes, for the public URL of Qdrant, pre-filled with `qdrant.<domain>` on the edge
(`<app-host>:6333` with direct port access). Non-interactively:

```bash
tools/papaia-ctl setup -y --rag --qdrant-host=https://qdrant.example.com
tools/papaia-ctl start
```

`--qdrant-host` is optional, `--no-rag` switches the profile off again, and a run without either
flag leaves the choice and the URL as they are. The URL is stored as `QDRANT_PUBLIC_URL` in
`$PAPAIA_CONFIG_DIR/.env` even while the profile is off. With the bundled Nginx Proxy Manager,
`start` also creates a proxy host for it if it is a plain subdomain. The ingester gets no public
name: it has no web interface, and papaia-manager and LibreChat reach it over `papaia-net`. The
secrets are generated by `setup`; `ai/rag/.env` holds them.

`setup` refuses to switch the profile on while the `qdrant`, `qdrant-connect` or `qdrant-ingest`
add-on is active, because both start services of the same names on the same ports. Stop and
deactivate the add-on first (`papaia-ctl addon stop <name> --clean-up`, then `addon remove
<name>`); its volumes are kept.

With the bundled Keycloak, `start` also creates what the module needs in an existing realm: the
resource-server clients `mcp-qdrant` and `mcp-qdrant-ingest` (no login flows), the audience
mappers on the `librechat` client, and the realm roles `qdrant-admin` and `qdrant-ingest-operator`
(both are part of `papaia-admin`), plus the realm role `rag-user`, which is part of no
composite. A client that already exists is left as it is; the
`qdrant-ingest-ui` client of an older install is no longer used and can be deleted. With an
external OIDC provider, create the same objects there yourself.

**First steps after the first start**

1. Give the model gateway an embedding model. Nothing can be embedded or searched before that.
   - With LocalAI, activate its line in the LocalAI `models.txt`
     ([LocalAI models in LiteLLM](#localai-models-in-litellm)). Otherwise declare it with
     `type: embedding` in `$PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/models.yaml`, which both
     gateways take
     ([docs/model-gateway.md](docs/model-gateway.md#models-and-keys-of-your-own)). A model added
     in LiteLLM's Admin UI is not on the keys of the search server and the ingester
     ([docs/rag.md](docs/rag.md#model-keys)).
   - Name it in `PAPAIA_DEFAULT_EMBED_MODEL` in `$PAPAIA_CONFIG_DIR/.env`: the gateway then
     serves it as `papaia-embed` too.
   - LibreChat's own file search embeds with the model `RAG_EMBEDDINGS_MODEL` in
     `$PAPAIA_CONFIG_DIR/ai/librechat/.env` names (default `nomic-embed-text`) and answers with
     an error while the gateway has no embedding route of that name. Set it to `papaia-embed`,
     or to the name of the route. Vectors belong to one model: after a change, files that were
     embedded before have to be embedded again.

   Run `papaia-ctl start` afterwards. `setup` leaves this step out when the rendered
   configuration of the active gateway already has the model of `RAG_EMBEDDINGS_MODEL`; with
   agentgateway, `papaia-ctl doctor model_gateway` warns while that setting names none of its
   embedding routes.
2. Give the people who run ingestion through the MCP tools the `qdrant-ingest-operator` realm
   role. Without it the ingester's MCP tools reject them. `qdrant-admin` is a break-glass role
   for the MCP server's access rules; both are included in `papaia-admin`. Give `rag-user` to
   the people whose workplace start page shows the number of their own documents (widget
   *My documents*, [docs/rag.md](docs/rag.md#start-page-widget)); it decides only what the start
   page shows, the search server still checks every call.
3. Open [papaia-manager](#papaia-manager) and its *RAG* menu (administrators only). It creates the
   connection `default` to the integrated Qdrant itself, and it is where collections and their
   access roles, the embedding of files and the ingest jobs, their runs and the credentials of
   remote sources are managed. The ingester has no web interface of its own.
4. Without the `manager` profile (see [papaia-manager](#papaia-manager) for the hosts it runs on) there is no interface:
   edit the catalog files `jobs.yaml`, `connections.yaml` and `secrets.yaml` in
   `$PAPAIA_CONFIG_DIR/ai/rag/catalog` yourself, as the qdrant-ingest documentation describes.
   Sources of type `local` read `$PAPAIA_CONFIG_DIR/ai/rag/documents` unless `QI_LOCAL_MOUNT`
   points elsewhere.

**Exposure.** The Qdrant port gives whoever holds the api-key full access and bypasses the MCP
server's role checks, so keep `HOST_IP` on a trusted interface. The ingest port is a control
plane: `/v1` takes a static token and `/mcp` takes OIDC. Do not publish it through a reverse proxy.

The three volumes (`qdrant-storage`, `qdrant-ingest-cache`, `qdrant-ingest-state`) belong to the
module `rag`, so `papaia-ctl backup` includes them and `restore --only=module:rag` restores them.

The ingester runs as the account in `UID` and `GID` of the root `.env`, while its image presets
1000:1000 as the owner of the folders the two volumes are mounted at. The one-shot service
`qdrant-ingest-init` therefore hands `qdrant-ingest-cache` and `qdrant-ingest-state` to that
account before every start of the ingester; it changes only what does not belong to it yet, so it
writes nothing on later starts. Both services mount the two volumes with `nocopy`, so that Docker
does not give a volume that is still empty the image's owner again. An existing installation with
another UID works after the next `papaia-ctl start`, with no manual `chown`.

### Outbound mail

The `smtp` profile adds one service, `smtp-relay`, a Postfix relay that every service of the stack
sends its mail through. The relay holds the credentials of your real mail server (your provider's
smarthost) and forwards to it, so Keycloak and the add-ons that attach it talk to `smtp-relay:587`
without a login and without TLS inside the Docker network, and nothing else needs your provider's
password. Without the profile the stack sends no mail.

What you get once it is on: Keycloak's login page offers **Forgot password?**, and
[papaia-manager](#papaia-manager) can email a link when it creates or resets an account. It does
not change who can sign in or how.

**Enable it** with `papaia-ctl setup`: the wizard asks whether to send mail and, on yes, for the
mail server, how to connect (STARTTLS, TLS or none), its port, the login and password and the sender
address. Non-interactively:

```bash
PAPAIA_SMTP_PASSWORD='the-password' \
  tools/papaia-ctl setup -y --smtp --smtp-host=smtp.example.org --smtp-user=mailer \
  --smtp-from=noreply@example.org
```

`--smtp-security` defaults to `starttls` (port 587); `--smtp-security=tls` uses implicit TLS
(port 465). A mail server that needs no login takes `--smtp-no-auth`. Everything but the password
is stored in `infra/smtp-relay/.env` and kept on re-run; leave the password out and the stored one
stays. The `--smtp-*` options store the settings whether the relay is on or off (without `--smtp`
the profile does not change), so the mail server can be prepared first and switched on later. The password is kept in `$PAPAIA_CONFIG_DIR/infra/smtp-relay/upstream-password` (mode 0600)
and is never written to an `.env` file or passed as an argument, so it can contain any
character except line breaks and cannot start or end with a space. `--no-smtp` switches the
profile off and keeps the settings and the password for a later opt-in.

Credentials never go out unencrypted: with `starttls` or `tls` the relay verifies the mail server's
certificate against the system CAs, and `setup` refuses a login together with `--smtp-security=none`.
A mail server with a certificate from a private CA is not supported yet.

**Keycloak.** A new realm is imported with the relay as its mail server and the reset link
switched on. An existing realm is updated by `papaia-ctl start` (or `keycloak-role-sync`) the same
way, once; a mail server somebody configured by hand in the realm is never overwritten, and
`start` says so. Switching the profile off clears the relay from the realm again.

**Senders and recipients.** The relay accepts mail only for the domain of the sender address, and
only from the private ranges Docker hands out. Your provider decides which sender addresses it
accepts: a verified identity, a mailbox, an alias. A mail the provider refuses is returned to the
sender address. The relay also refuses recipients whose domain does not resolve, so accounts with a
made-up address (the seeded `*.lan` ones, say) cannot receive mail.

**One sender for every mail.** Whatever a module or Keycloak writes into `From`, the relay sends
the mail as `<name of the installation> <sender address>` and drops a `Sender` header, so a task
from Flow and a reminder from the assistant arrive from the same sender. The name is `name` in
`$PAPAIA_CONFIG_DIR/overlay/platform/branding.yaml` (the name the interfaces show; `papAIa`
without it; `papaia-ctl settings set branding.name …` writes it). After a rename the relay and
Mein Bereich take the new name over with the next `papaia-ctl start` (or `setup`); the start
recreates the relay. A name with characters beyond letters, digits, spaces, `-`, `_` and `+` is
sent encoded (RFC 2047); `$`, `#`, quotes and backslashes cannot be part of it, and a start with
such a name stops before anything is started.

**Text and a link only.** Notifications of the modules are rendered with the mail template of
papaia-kit (`dist/mail/notification.{html,txt}.j2`: subject `<kind>: <title>`, first line
`From <module>`, one link to the object, the module named again in the footer) and carry no content
from integrations. The relay enforces the part it can see: a mail with an attachment, or with a
part that is not text, HTML or an image, is refused with `550 5.7.1` and never queued.

**Delivery is asynchronous.** The relay accepts a message and delivers it from a queue. Keycloak or
papaia-manager reporting that a mail was sent therefore means it reached the relay. If the mail
server is down, the message waits and is retried every five minutes at first, with growing
intervals up to about an hour, and returned to the sender after a day. The queue sits on the
volume `smtp-relay-queue` and survives a restarted relay. To look at it, with the container name
of your project (`papaia-smtp-relay-1` for the default one):

```bash
docker exec papaia-smtp-relay-1 postqueue -p   # list the queue
docker exec papaia-smtp-relay-1 postqueue -f   # try again now
docker logs papaia-smtp-relay-1                # what was delivered, refused, deferred
```

`papaia-ctl doctor` checks the connection to the mail server and reports a waiting queue.

**Add-ons.** `smtp-relay` is attachable: an add-on that lists it under `networks.attach` and
declares `requires.addon_api: 3` can send through it. Any container on a network the relay is
attached to can send mail as the sender domain without a login, so attach it only to add-ons you
trust.

The relay's one volume (`smtp-relay-queue`) belongs to the module `smtp-relay`, so `papaia-ctl
backup` includes it and `restore --only=module:smtp-relay` restores it. The password is in the
configuration backup in plain text, like the other secrets. The design and its limits are in
[ADR 0007](docs/adr/0007-outbound-mail-through-an-internal-relay.md).

### LocalAI models in LiteLLM

LiteLLM is LocalAI's only API client. While the `localai` profile is on, every render adds the
LocalAI models to LiteLLM's `model_list`: a model is registered under its YAML `name` when a model
YAML in `ai/localai/models/` points (`parameters.model`) at the file of an active line in
`ai/localai/models.txt`. A YAML with `embeddings: true` is registered as an embedding model. The
shipped list has every line commented out, so nothing is registered and downloaded until you
activate lines.

Change the list through an overlay copy, not the rendered file, which every render overwrites:

```bash
mkdir -p "$PAPAIA_CONFIG_DIR/overlay/ai/localai"
cp src/ai/localai/models.txt "$PAPAIA_CONFIG_DIR/overlay/ai/localai/models.txt"
# uncomment e.g. the Qwen2.5-1.5B and nomic-embed-text lines, then
tools/papaia-ctl start
```

`start` renders the new `model_list`. LiteLLM reads its configuration only when it starts, so
the rendered file's hash is a label of the `litellm` service
(`overrides/docker-compose.litellm-config.override.yml`): `start` recreates LiteLLM whenever the
configuration changed, after any other edit of the LiteLLM overlay too, and leaves it running
when nothing changed (except on Docker Desktop, where `start` recreates every container). A
`start --profiles=LIST` without `litellm` does not touch LiteLLM; the next `start` that includes
it does.

The shipped YAMLs cover every line of the list. For a model of your own, put its YAML (named
`<name>.yaml` after its `name`, which is how LocalAI finds it on the first request) in
`$PAPAIA_CONFIG_DIR/overlay/ai/localai/models/` and its URL in the overlay `models.txt`. Only
the `*.yaml` files at the top of that directory are used, as the init job copies nothing else;
other files there (a `.yml`, a dotfile) are ignored. Runtime settings such as `context_size`,
`threads` and `f16` are top-level keys of a model YAML; LocalAI ignores them under `parameters`.
An entry of the LiteLLM overlay with the same `model_name` replaces the generated one.

The shipped chat models bound the prompt cache that llama.cpp keeps in host RAM, with
`options: [cache_ram:2048, ctx_checkpoints:4]`: 2 GiB and four context checkpoints per slot
instead of LocalAI's defaults of 8 GiB and 32. Without the bound, the backend process of a chat
model grows towards 8 GiB over hours of long prompts, even when every layer runs on a GPU. To
give a model more, put an overlay YAML of the same name with only `options: ["cache_ram:8192"]`:
the overlay's items are added after the shipped ones, and the last value of an option wins.
`cache_ram:0` turns the cache off. A model of your own starts without a bound unless its YAML
sets one. The native LocalAI on a Mac reads the same YAMLs.

The prompt cache lives in memory only. LocalAI 5 can also keep the prompts it evicts, with
their KV state, on disk for up to seven days; the stack starts it with
`LOCALAI_PROMPT_CACHE_DISK=false` (container and native runtime), so LocalAI writes no
prompt to disk. From 1.13.0 on, `start` also removes
`prompt-cache/` from LocalAI's data directory (the `localai-data` volume, or `data/` of a
native LocalAI), which LocalAI 5.2 of release 1.12.0 filled; the rest of that directory stays.

A YAML you delete from the overlay leaves the rendered directory on the next render. The next
`start` removes it from LocalAI's models directory and recreates LocalAI, which would list the
model until then (restart a [native LocalAI](#native-localai-on-apple-silicon) yourself). Only
YAMLs that papAIa wrote are removed: the render records its files in `ai/localai/.rendered-models`,
the init job in `.papaia-model-configs.txt` in the models directory. Downloaded model files, models
from LocalAI's gallery and YAMLs you put into the rendered directory by hand stay, as do YAMLs
installed by a release without these records; delete those by hand.

LiteLLM authenticates with `LOCALAI_API_KEY`, which `setup` generates in `ai/localai/.env` and
copies to `ai/litellm/.env`; an existing installation receives it on the next `start`. A key
you change in `ai/localai/.env` reaches LiteLLM only on the next `setup`. The
generated entries name only the variable (`os.environ/LOCALAI_API_KEY`), never the key. A request
with this key has admin rights in LocalAI (it can install and delete models), so keep it out of
other clients.

A model downloads to `<file>.part` and is renamed when it is complete, so an interrupted
download is fetched again on the next `start`.

> **Upgrading:** if you registered a LocalAI model in the LiteLLM Admin UI under one of the
> generated names (`store_model_in_db: true`), LiteLLM now has two deployments for that name and
> splits the traffic between them. Delete the Admin UI entry.

### Voice (local speech)

The `voice` profile adds two internal services: `speaches`, a Whisper server for speech-to-text,
and `chatterbox`, a Chatterbox Multilingual server for text-to-speech. Neither publishes a host
port. LiteLLM fronts both as the models `voice-stt` and `voice-tts`, so any holder of a LiteLLM
key can call `/v1/audio/transcriptions` and `/v1/audio/speech` on the LiteLLM endpoint — an
automation, an agent, your own web app — with spend tracking attached, and LibreChat's speech
panel goes through the same routes. Audio is processed on your host; nothing reaches a cloud
service. LibreChat is not required.

In the [workplace](#workplace-work) (papaia-work 0.6.0 and later) a button at the input puts
dictated speech into the field, for the person to check and send, and a button at an answer
reads it aloud. Audio goes through the workplace's server and the gateway, never from the
browser to another service, and is not kept. The routes take every data class by default,
since the engines run on your host ([model gateway](docs/model-gateway.md#data-class-of-a-route)).
The speech engine reads with the language of its configuration
(`generation_defaults.language`, German), also an English answer: the gateway passes no
language with a request.

What you get in LibreChat once it is on: a microphone button next to the message box, spoken replies,
and transcription of uploaded audio files. Defaults are tuned for German (`languageSTT: de-DE`);
each user can change language, voice and engines under **Settings → Speech**. A semi-automatic
voice conversation works with one keypress per turn (Shift+Alt+L starts the recording; it stops
on silence, sends, and the reply plays back automatically). Spoken replies use the browser's own
voice by default — the local TTS engine is wired up but **opt-in per user** (switch
**Settings → Speech → Text-to-speech engine** to `External`), because on CPU it synthesizes
slower than real time and LibreChat cuts off a playback stream that stalls 15 s. On a host with
an NVIDIA or AMD GPU, install the accelerator image instead (`--voice-variant`, prompted during
setup) — then the local voice is fast enough for live playback and worth making the per-account
default. Calls through the `voice-tts` LiteLLM route are not affected by the playback timeout —
generating audio files from an automation just takes its time.

**Enable it** with `papaia-ctl setup`: the wizard asks whether to install the voice engines.
Non-interactively:

```bash
tools/papaia-ctl setup -y --voice
```

**Requirements and first start.** The TTS model stays resident once loaded — plan roughly
**6 GB of RAM on top** of the stack's baseline (the container is capped by `VOICE_TTS_MEM_LIMIT`,
default 8g). On the first start the models are downloaded from huggingface.co into named volumes
(~1.6 GB Whisper, installed by the one-shot `speaches-model-init` container; ~3.2 GB Chatterbox,
fetched by the server itself — it answers requests only once that is done); later starts are
offline. An interrupted download is resumed on the next start. For an air-gapped installation,
run the first start on a connected network or copy a populated
`speaches-hf-cache` / `chatterbox-hf-cache` volume over. On a CPU-only host, speech-to-text is
fast enough for dictation; text-to-speech lags behind real time, which is why spoken replies
default to the browser engine (see above). With `--voice-variant=nvidia` (CUDA) or `--voice-variant=hipblas`
(ROCm) the TTS engine runs on the GPU through a generated override in
`$PAPAIA_CONFIG_DIR/overrides/` — the same mechanism as the LocalAI accelerator images, with the
same host prerequisites (driver plus, for NVIDIA, the Container Toolkit). Both engines process
one request at a time; they are sized for a handful of users speaking occasionally, not for
parallel transcription jobs.

**The microphone needs a secure context.** Browsers only expose recording on HTTPS pages or on
literally `localhost` — on `http://host.docker.internal:8000` or a plain-HTTP LAN address the
microphone button reports a permission error. Use the HTTPS route of your reverse proxy (or
`http://localhost:<port>` on the host itself).

**Models and voices.** The transcription model (`deepdml/faster-whisper-large-v3-turbo-ct2`, MIT)
is named twice: `VOICE_STT_MODEL` in `ai/voice/.env` tells the init container what to install,
and the LiteLLM route sends the same id per request. Swapping the model (for example for a
German fine-tune, or `Systran/faster-whisper-small` on tight memory) means: set
`VOICE_STT_MODEL`, add a route for the new id under a **new** model name through the LiteLLM
overlay (`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml` — `model_list` entries merge
additively, so an overlay entry reusing the name `voice-stt` would be load-balanced against
the shipped route, not replace it), and point `speech.stt.openai.model` at the new name
through the LibreChat overlay. The TTS server is configured through
`ai/voice/chatterbox.yaml` (same overlay mechanism). The TTS engine clones whatever reference
voice a request names — accent included — so the module ships two public-domain German
audiobook voices (default `Karlsson.wav`, see `src/ai/voice/voices/README.md` for sources and
how to add your own); the English samples inside the image remain selectable. The engine
watermarks its audio output (Resemble Perth), which makes generated speech identifiable as such.

**Operator note (GDPR).** Voice recordings are personal data. Recorded audio is transcribed and
discarded, but the **transcripts become ordinary chat messages**: they are stored in LibreChat's
MongoDB and indexed by Meilisearch like anything a user types. Add the voice feature to your
records of processing activities and inform your users. Note also that the browser speech
engines (`Browser` STT/TTS in the user settings) use whatever the browser provides — on many
platforms that is a cloud service of the browser vendor, not a local engine.

The engines' volumes hold only re-downloadable model caches; `papaia-ctl backup` includes them
like every named volume. The design, the engine choice and its trade-offs are in
[ADR 0011](docs/adr/0011-local-voice-as-an-optional-core-profile.md).

### GPU acceleration for LocalAI

LocalAI is pinned to the CPU image by default. Upstream publishes one image per accelerator
for every release, and `papaia-ctl setup` picks between them: with the `localai` profile
enabled it probes the host, reports what it found, and asks which image to install.

| Choice | Image tag | Host prerequisites |
|---|---|---|
| CPU | `localai/localai:<version>` | none |
| NVIDIA GPU (CUDA) | `…-gpu-nvidia-cuda-13` / `…-cuda-12` | proprietary driver + [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html) |
| AMD GPU (ROCm) | `…-gpu-hipblas` | ROCm kernel driver (provides `/dev/kfd`) |
| Intel GPU (SYCL) | `…-gpu-intel` | none — the backend ships its own driver |
| Vulkan (generic) | `…-gpu-vulkan` | a Vulkan-capable GPU driver |

**The stack installs none of these prerequisites.** Detection reports what the host exposes at
the moment setup runs; every option stays selectable regardless, so you can configure the stack
before installing the driver. Picking an undetected variant prints a warning.

The CUDA major version is taken from the installed driver, so NVIDIA hosts get CUDA 13 on
recent drivers and CUDA 12 on older ones. Non-interactively:

```bash
tools/papaia-ctl setup -y --app-host=https://papaia.example.com --localai-variant=auto
```

`auto` resolves to the best detected variant; a concrete name (`intel`, `hipblas`, …) forces
one. Omitting the flag leaves the current choice untouched.

Only the *variant* is stored, as `LOCALAI_IMAGE_VARIANT` in `$PAPAIA_CONFIG_DIR/.env`. The
LocalAI version stays pinned in `src/ai/localai/docker-compose.yml`, and the accelerator tag is
recomposed from it on every render — so `papaia-ctl upgrade` moves GPU installs forward just
like CPU ones. The image swap and the device passthrough live in a generated
`overrides/docker-compose.localai-gpu.override.yml`; selecting CPU deletes that file again.

Two caveats worth knowing:

- **Intel:** upstream reports hangs with memory-mapped models. Set `mmap: false` in overlay
  copies of the model YAMLs under `$PAPAIA_CONFIG_DIR/overlay/ai/localai/models/`.
- **AMD:** cards ROCm does not target out of the box need `HSA_OVERRIDE_GFX_VERSION` /
  `GPU_TARGETS` in `src/ai/localai/.env` (both are pre-documented there, commented out).

### Native LocalAI on Apple Silicon

Docker Desktop's VM has no access to the Apple GPU, so LocalAI in its container runs on the CPU
(in the default 8 GB VM it cannot even load a 7B model next to the stack). On an Apple Silicon
Mac with Docker Desktop, LocalAI can run as a process on the Mac instead, on the GPU (Metal),
with the same model list and the same [LiteLLM registration](#localai-models-in-litellm). The
decision and the measurements are in
[ADR 0012](docs/adr/0012-serve-local-inference-on-apple-silicon-through-a-native-localai.md).

```bash
tools/papaia-ctl setup -y --app-host=http://localhost --local-ai --localai-runtime=native
tools/papaia-ctl start
```

Interactively, `setup` asks on such a Mac (default *native*). What changes with `native`:

- No `localai` container runs and no LocalAI image is pulled. The init job still downloads
  the models, into `<PAPAIA_WORKSPACE_DIR>/localai/<COMPOSE_PROJECT_NAME>/models`.
- `start` installs the LocalAI release that `src/ai/localai/docker-compose.yml` pins into
  that directory (`bin/`), after checking it against the release's published checksum, and
  writes `run-localai` next to it. After `docker compose up` it runs that script as a
  launchd job of the logged-in user (a LaunchAgent,
  `~/Library/LaunchAgents/de.fidonis.papaia.<COMPOSE_PROJECT_NAME>.localai.plist`) and waits
  up to 60 s for `/readyz`. Nothing is left to start by hand, and LocalAI keeps running after
  the terminal is closed. The first start downloads the Metal backend (internet access
  needed) and can take longer than 60 s: `start` then says so, with the log path, and LocalAI
  keeps starting in the background. After an upgrade that moves the pin, `start` installs the
  new binary and restarts the job; the Metal backend in `backends/` stays as it is until
  `local-ai backends upgrade` replaces it (command in the upgrade notes of 1.16.0,
  [CHANGELOG.md](CHANGELOG.md)). LocalAI reads `LOCALAI_API_KEY` once, when it starts, so
  `start` also restarts the job when the key changed (`setup --force`, a restore); it keeps
  a sha256 fingerprint of the key in `run-localai.key-sha256` for that, never the key. A
  restart that is due stays noted in `run-localai.restart-pending` until launchd has done
  it, so a `start` that ends early (a failed `docker compose up`) does not lose it.
- `stop` unloads and disables the job, so LocalAI stays off after a logout or a restart of
  the Mac until the next `start`. launchd restarts LocalAI when it crashes (not after a clean
  exit), at most every 10 s. `stop --clean-up --volumes --profiles=localai` also deletes
  `models/` and `backends/`; `uninstall` removes the job, the plist, `run-localai` and
  `bin/`, and `uninstall --clean-up` the whole LocalAI directory.
- LocalAI writes its output to
  `<PAPAIA_WORKSPACE_DIR>/localai/<COMPOSE_PROJECT_NAME>/logs/localai.log`.
  `launchctl print gui/$(id -u)/de.fidonis.papaia.<COMPOSE_PROJECT_NAME>.localai` shows the
  job's state, its process and its last exit code.
- macOS may deny a launchd job access to `~/Documents`, `~/Desktop` and `~/Downloads`.
  `setup` warns when the LocalAI directory or the configuration directory (the job reads the
  key from `$PAPAIA_CONFIG_DIR/ai/localai/.env`) lies below one of them; keep the workspace
  (the directory that holds the `papaia` checkout) and `--config-dir` elsewhere.
- The first switch to `native` seeds `$PAPAIA_CONFIG_DIR/overlay/ai/localai/models.txt` with
  Qwen2.5-7B-Instruct (Q5_K_M, 5.4 GB, about 58 tokens/s on an M4 Max) and `nomic-embed-text`.
  Whether the 7B model runs without swapping on a 16 GB Mac next to the stack is not measured
  yet; on a small Mac, activate the 1.5B line of the list instead. An existing overlay list is
  left alone. The first download of 5.4 GB can take an hour or
  more.
- LocalAI listens on `127.0.0.1:<LOCALAI_EXT_PORT>` only, and its web UI is at
  `http://localhost:<LOCALAI_EXT_PORT>` on the Mac. There is no login: the macOS build of
  LocalAI has no user database, so `LOCALAI_API_KEY` (which has admin rights in LocalAI) is the
  only protection. LiteLLM reaches it at `http://host.docker.internal:<LOCALAI_EXT_PORT>/v1`.
- `doctor` reports the process and its launchd job as `localai_native`; `status` no longer
  lists a missing `localai` container.
- The models are not in the backup; `start` downloads them again after a restore.
- `setup --localai-runtime=container` followed by `start` brings the container back and
  removes the override. It works on any host, also on a Mac whose Docker Desktop is not
  running and with a configuration restored on another machine. `setup` unloads and disables
  the launchd job and removes its plist, so the job neither keeps `LOCALAI_EXT_PORT` nor comes
  back at the next login. The same happens when LocalAI is switched off
  (`--enable-local-ai=false`); the message names which of the two it was. Where `setup`
  cannot reach launchd (papaia-manager), it warns: the next `start` on the Mac removes the
  job before the container starts, `stop` there unloads it, and until then `doctor` on the
  Mac reports it. `bin/`, `run-localai` and the
  models stay for a later switch back (`uninstall` removes them). The seeded model list
  stays, and models in the old `localai-models` volume are not moved in either direction.
- An interactive `setup` on a host that can never run the native process (no Apple Silicon or
  another Docker engine) switches a stored `native` back to `container` and says why. On a Mac
  whose Docker Desktop does not answer it asks instead, with `native` as the default. `setup -y`
  keeps `native` in both cases and warns.

When papaia-manager runs `start` or `stop` from its container, only the Compose part runs:
the launchd job belongs to the user logged in on the Mac, and the manager skips it with a
warning. Run `tools/papaia-ctl start` or `stop` on the Mac for LocalAI.

**Other servers on the host.** Any OpenAI-compatible server on the Mac (LM Studio,
`mlx_lm.server`, Ollama) can serve papAIa the same way, by hand: add an entry to the LiteLLM
overlay with `api_base: http://host.docker.internal:<port>/v1`. Such a server is outside
`papaia-ctl` (`start`, `stop`, `status`, `doctor`, `backup`) and outside the login; LiteLLM's
keys and teams are its access control. On Docker Engine, where `host.docker.internal` does not
resolve in the LiteLLM container, use the gateway address of `papaia-net`
(`docker network inspect papaia-net --format '{{(index .IPAM.Config 0).Gateway}}'`).

### Distributed installations

> The distributed mode has been validated by hand on a two-node split with a firewall
> between the nodes; the [two-node validation](docs/distributed-validation.md) describes the run that is recorded
> on its tracking issue. Mind the [limits](docs/distributed.md#limits) that hold by design.

papAIa can run on several machines: for example Nginx Proxy Manager, Keycloak, the mail relay
and LiteLLM on an edge node in a DMZ, and LibreChat, the RAG system, LocalAI and papaia-manager
behind it. Every service keeps its address on every node (`keycloak:8443`, `litellm:4000`). A
link gateway on each node carries the connections between nodes over mutual TLS, and the
controller (the machine `papaia-ctl` runs on) reaches the other nodes over SSH through a
forced command that accepts a short list of verbs.

A distributed installation is set up as a new installation (see [`setup`](#setup)), runs with
the same commands (`start`, `stop`, `status`, `doctor`, `backup`, `restore`, `upgrade`,
`addon`), and adds [`topology`](#topology) and [`node`](#node). The operator guide covers
planning, the firewall, backups, upgrades, add-ons, the security notes and recovery:
[docs/distributed.md](docs/distributed.md).

### Image pinning and signatures

Every image in the compose files is pinned as `name:tag@sha256:<digest>`: a tag alone can be
moved to other content, a digest cannot. A test (`tools/tests/test_images.py`) refuses an image
without tag or digest, `latest`, a development tag such as `dev` or a branch name. An image
whose upstream keeps no tag for the pinned build may stay digest-only through an entry in
[`compat/image-exceptions.yaml`](compat/image-exceptions.yaml), with a reason and an expiry of
at most 90 days. The sidecar image of `backup` is pinned the same way.

**Own images of the core.** Services that run code of this repository (`papaia-egress`,
`papaia-lifecycle`, `papaia-audit`, `papaia-people`, `papaia-chat-relay`,
`papaia-docker-gate`, `papaia-extract`) run it from images built here, `ghcr.io/fidonis/papaia-<service>`, listed
in [`compat/own-images.yaml`](compat/own-images.yaml) and pinned with the core `VERSION` as
tag. `tools/build-images` builds them for linux/amd64 and linux/arm64 (reproducibly: the same
inputs give the same digest), signs them, pins the digests and prints their entries for the
bill of materials; they pass the check below only when listed and signed, like every other
image (see [`docs/compatibility.md`](docs/compatibility.md#own-images-of-the-core)).

**Check before `start` and `upgrade`.** Before any container starts, `papaia-ctl` lists the
images the installation is about to run and checks each one. `start` on a single host lists
them with Compose: the active profiles, the files `src/docker-compose.yml` includes and the
same override files `up` gets, plus each active add-on with its own list. Images of a profile
the installation does not enable, and the link gateway (`src/infra/link-gateway/`, which only a
node of a distributed installation loads), are not about to run and are not checked; a later
`start` that enables such a profile checks its images then. A distributed installation checks
every image the tree pins, because its services start on other nodes. On a host where the
bundled Keycloak publishes no port, the Keycloak admin steps (role sync, realm sync,
post-restore, the clients of an add-on) run in a one-shot container with the image of
`papaia-manager` (`src/manager/docker-compose.yml`); that image is an image the installation
runs, so `start`, `upgrade`, `restore` and the add-on commands check it too, even with the
`manager` profile off, and it is pulled through `PAPAIA_IMAGE_MIRROR` with the same digest
([ADR 0033](docs/adr/0033-check-and-mirror-the-runner-of-the-admin-steps-and-fail-start-on-a-failed-role-sync.md)).
Each image must meet both conditions:

1. It is listed, with the same digest, in the signed suite bill of materials of the
   checkout, `compat/suite-<VERSION>.yaml` with `compat/suite-<VERSION>.yaml.sig` (see
   [`docs/compatibility.md`](docs/compatibility.md)). The bill of materials is trusted only
   through the release key pinned in the checkout, `compat/release-key.pub`; it must have the
   scope `delivery` and the version in `VERSION`, so an older or a test bill of materials is
   refused.
2. It carries a valid cosign signature (`cosign sign --key`, cosign 2.x) by the key of that
   bill of materials. The signature is read from the repository the release names in
   [`compat/image-signatures.yaml`](compat/image-signatures.yaml) (cosign's
   `COSIGN_REPOSITORY`; tag `sha256-<digest>.sig`) and checked with `openssl`; no cosign
   binary is needed on the host.

Any mismatch aborts with the image and the reason, for example `digest differs from the bill
of materials` or `no signature`, and no container is started. Without
`compat/release-key.pub` or without the bill of materials the check refuses: images are
never checked against a key taken from the file it vouches for.

**Upgrade: the installed release vouches for the next one.** `upgrade` checks the images the
installation will run after the upgrade before it backs up, stops or moves anything. On a
single host these are the services of the target's Compose project that the installed
`COMPOSE_PROFILES` enable, with the accelerator images of the installed
`LOCALAI_IMAGE_VARIANT` and `VOICE_TTS_IMAGE_VARIANT` and the image mirror; a distributed
installation checks every image the target pins, in every profile and variant. An image of
an installed profile that the target's bill of materials does not list, or that is not
signed with its key, stops the upgrade with nothing changed. The target's bill of
materials must be signed with the release key of the *installed* checkout. A release that
changes the key ships `compat/release-key-rotation.yaml`, a signature by the previous key
over the new `compat/release-key.pub` (`cosign sign-blob --key <previous key>
compat/release-key.pub`); without it a target with another key is refused, however
consistent its own files are. The images of the active add-ons are checked in the same step, against the target's bill
of materials. An installation without a pinned release key cannot upgrade without
`--insecure-images`. The checkout is then moved to exactly the commit that was checked, and
the second phase checks what it starts against the same anchor. The first upgrade from a
core that pinned no release key is the exception: its first phase hands no anchor over, so
the second phase checks against the target's own key and prints that key's fingerprint;
compare it with the published one, obtained out of band (see
[`docs/compatibility.md`](docs/compatibility.md#bootstrap-the-first-upgrade-to-a-pinned-key)).

**Registry access.** The signatures are read with the host's Docker credentials when there
are any (`docker login`, credential helpers); anonymously otherwise. A signature verified
once is remembered per release key and digest in `$PAPAIA_CONFIG_DIR/cache/` (mode `0600`),
so a repeated `start` does not ask the registry again; the bill of materials is checked every
time. A rate limit (HTTP 429), a server error or no connection is reported as "registry not
reachable": `start` and `upgrade` refuse, `doctor` warns. Docker Hub limits anonymous pulls
tightly; log in on the host if the check runs into the limit.

**`--insecure-images`** skips the check for this one command (`start`, `upgrade`, `restore`,
`addon install`, `addon start`, `addon upgrade`, `addon rollback`). It prints a banner and writes one journal row (event
`image_verification_skipped`, the command and the number of images; no image content) to
`$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl` (mode `0600`). The flag is not stored anywhere:
the next command checks again. `upgrade --insecure-images` writes two such rows, one when it
skips the check of the target and one when its second phase starts the stack; both carry the
same correlation id.

**`--test-trust-anchor=FILE`: release candidates.** A pre-release core (`VERSION` with a
pre-release part, for example `1.10.0-rc.1`) can be tested end to end against a bill of
materials of candidate images signed with a local test key. `start`, `upgrade`, `pairing
list`, `pairing confirm`, `suite verify`, `setup`, `restore`, `restore-scoped`, `addon
install`, `addon start`, `addon upgrade` and `addon rollback` take
`--test-trust-anchor=FILE`, a P-256 public key file as `cosign generate-key-pair` writes it.
In the four `addon` commands the option reaches only the checks of the add-on's images and,
except in `addon start`, the offer check (Paperless only when the bill of materials lists
its gate). In every one of these commands it also reaches the check of the add-ons with a name
of the suite ([architecture](docs/architecture.md), "Names of the suite"), but not under the
security profile `kritis`:

```bash
papaia-ctl addon upgrade paperless --path=/opt/addons/paperless-1.7.0-rc.1 --test-trust-anchor=/path/to/test-key.pub
papaia-ctl addon rollback paperless --test-trust-anchor=/path/to/test-key.pub
```

With the option, `addon upgrade --dry-run` writes the journal rows below too.
In `restore` and `restore-scoped` the option reaches only the image checks of the restore:
the images of the Keycloak profile (with the runner of the admin steps) before the pending
post-restore step, the images of each restored add-on before it starts and, for a whole
restore, the check of the `start` it ends with. Without the option, a candidate whose bill
of materials has the scope `test` still stops the restore with exit code 3 before Keycloak
starts. In `setup` the option reaches only
the steps that read the bill of materials: the modules on offer in the question round
(`--answers=FILE` or the questions on the terminal), the pairing step (`pairing list
--digest`, `pairing list` and, with `--approve-pairings=SHA256` or a confirmation on the
terminal, `pairing confirm`) and the module offer after it; every other step of setup is
unchanged.
Without the option, a candidate whose bill of materials has the scope `test` still stops
setup with exit code 3. For that one command the bill of materials
of the core's suite must have the scope `test`, be signed with exactly that key and name it;
the images must be signed with it. The rules
([ADR 0030](docs/adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)):

- A release `VERSION` refuses the option before anything else is read; so does any doubt
  about the version. In an `upgrade`, the installed core and the target must both be
  pre-releases.
- A `delivery` bill of materials keeps requiring the pinned `compat/release-key.pub`; with
  the option it is refused. A `test` bill of materials without the option is refused, as is
  one signed with another key. The pinned key is neither read nor changed.
- Only the command line sets it: no environment variable, `.env` entry or stored state, and
  it does not combine with `--insecure-images`. Every other command refuses it.
- A banner on standard error opens and closes the command (key fingerprint, scope `test`,
  `NOT FOR PRODUCTION`). Each check of a bill of materials with the anchor writes one
  journal row (event `test_trust_anchor_used`: command, key fingerprint, digest of
  the bill of materials, core version, operator, correlation id; `allowed` or `denied`) to
  `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl`.

```bash
tools/papaia-ctl setup -y --app-host=https://papaia.example.org --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl start --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl restore -y --identity=/path/to/backup.age --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl restore-scoped --only=addon:flow -y --identity=/path/to/backup.age --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl pairing list --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl pairing confirm --approve-pairings=SHA256 --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl addon install papaia-flow --path=/path/to/papaia-flow --test-trust-anchor=/path/to/test-key.pub
tools/papaia-ctl addon start papaia-flow --test-trust-anchor=/path/to/test-key.pub
```

**`--test-password-file=FILE`: the emergency account in a test.** An end-to-end test of a
release candidate runs on a fresh installation without an operator at a terminal, but
`breakglass create` and `breakglass rotate` show the password on `/dev/tty` and nowhere else.
On a pre-release core the two commands take `--test-password-file=FILE`, which hands the new
password to a file as well. It is limited the same way as the test trust anchor
([ADR 0030](docs/adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)):

- A release `VERSION` refuses the option, and so does any doubt about the version, before
  Keycloak is called or anything is written. `breakglass status` and every other command do
  not take it.
- Only the command line sets it: no environment variable, `.env` entry or stored state.
- `FILE` must not exist and must not be a symbolic link. It is created with mode `0600`,
  holds the password and one line feed and nothing else, and is removed again when the
  command fails. The account, its rights, the required action `CONFIGURE_TOTP`, the record
  and the audit row `breakglass_change` stay as they are: the second factor is set up at the
  first sign-in, as for any operator. A terminal that is attached still shows the password
  as before, but the command no longer needs one.
- A banner on standard error opens and closes the command. One journal row (event
  `test_password_file_used`: command, operator, core version, correlation id; never the
  password or the file) is written to `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl` before
  Keycloak is called, under the correlation id of the `breakglass_change` row.
- Without the option nothing differs: the password is shown on the terminal only.

```bash
tools/papaia-ctl breakglass create --address=ops@example.org --test-password-file=/path/to/new-file
tools/papaia-ctl breakglass rotate --test-password-file=/path/to/another-new-file
```

See [Emergency account](docs/permission-report.md#emergency-account) for the account itself.

**Mirror registry.** `PAPAIA_IMAGE_MIRROR` in the root `.env` (for example
`registry.example.com/papaia/`, ending in `/`) pulls every core image through a mirror. The
render writes `overrides/docker-compose.image-mirror.override.yml`, which puts the prefix in
front of each pinned reference, for example
`registry.example.com/papaia/quay.io/keycloak/keycloak:26.7.0@sha256:…`. The override names
only the services of the core's Compose project (`src/docker-compose.yml` and the files it
includes), so a single host neither checks nor starts the link gateway; on a node of a
distributed installation the gateway gets the mirrored image through the node's own
`overrides/docker-compose.link-gateway.override.yml`. The mirror must hold
each image under that path and the signature repository under the same prefix
(`registry.example.com/papaia/ghcr.io/fidonis/papaia-signatures`); the digests stay the same,
so the check above still applies. `PAPAIA_IMAGE_SIGNATURES` overrides the signature
repository for a mirror that keeps the signatures elsewhere.

**Add-on images.** The images of an add-on are checked the same way before it starts:
`start --addons` checks the core and every active add-on in one pass before the first
container, `upgrade` checks the active add-ons with the target before anything changes, and
`addon start`, `addon upgrade`, `addon rollback` and a scoped `restore` check the add-on they
start. Each add-on is checked with the `.env` its containers start with: the one in
`$PAPAIA_CONFIG_DIR/addons/<name>/`, which `start` copies into the add-on directory before the
check and a node uses for its add-ons, so an image variable set there is the one checked.
`addon install` checks the add-on's images before it is registered, when its `.env` does
not exist yet: it lists them with the `.env` install and start will leave in place (the
one in the configuration, if any, completed with the keys of the add-on's `.env.example`),
each value set later (a generated secret, the answer to a `CHANGE_ME` prompt, the model key,
a client secret the start generates) once with each of two stand-ins; a `CHANGE_ME` key whose
prompt names `default_from_core` gets the core's value, as a non-interactive install writes it.
The two lists must be equal, so no image depends on such a value; an add-on whose image does is refused before
anything is written. A listed image
with another digest, or without a valid signature, is refused. So is an image of a
repository the bill of materials lists under another tag, or untagged with a digest it does
not list: a repository of the delivery is never accepted from elsewhere.

An add-on whose image repositories the bill of materials does not list at all (one that is
not part of the delivery) is refused with its origin, the image digests, the operations it
declares with their effect and the networks it asks for. `upgrade` accepts such images with
`--accept-unlisted-images=ADDON` (see *Add-ons outside the target's delivery* under
[`upgrade`](#upgrade)). `addon upgrade --accept-unlisted-images` does the same for the new
version of one add-on: it shows the images of that version whose repositories the bill of
materials does not list (with `--dry-run` as well, without recording anything), and once the
add-on is switched to the new version it accepts exactly those digests for it, in addition to
what the version before was accepted with, so that `addon rollback` still passes the image
check. It is recorded with a `papaia.audit/1` row (event `addon_images_accepted`, with
`"command": "addon-upgrade"`). An image of a repository the bill of materials lists is never
accepted, and the option does not go with `--insecure-images`. Without it, `addon upgrade`
refuses the new digests before anything changes. `addon install
--accept-unlisted-images` accepts exactly those digests for that add-on: once the add-on is
registered (a failed install accepts nothing) they are recorded in
`$PAPAIA_CONFIG_DIR/trust/accepted-images.json` (mode `0600`) with a `papaia.audit/1` row
(event `addon_images_accepted`). An acceptance covers only the add-on it was given for, never
another add-on or the core; another digest of that add-on is refused again, and an image
without a digest cannot be accepted. For a module of the suite that no bill of materials
lists, the option confirms the module's files as well, in
`$PAPAIA_CONFIG_DIR/security/addon-files-confirmed.json` (event `addon_files_confirmed`).
`addon uninstall` drops the acceptance (event
`addon_images_forgotten`) and that confirmation (`addon_files_forgotten`); if the file cannot be read, the add-on is still uninstalled and a
warning names the file to repair.

**Who confirms.** Running `papaia-ctl` on the host is the `papaia-admin` role of the
installation: whoever may run it can start, stop and restore the whole stack. The
confirmation `--accept-unlisted-images` is therefore the `papaia-admin` confirmation, and the
audit row records it as `"role": "papaia-admin"` with the host login in `confirmed_by` (the
user behind `sudo` when there is one).

**At run time** `doctor` reports `image_signatures`: every running core container must run an
image that passes the same check, and the image it runs must have the pinned digest.

### Multi-environment setup

Several papAIa stacks can run side by side on one host without forking the repo.
`--env=NAME` namespaces the installation:

| `--env` | `COMPOSE_PROJECT_NAME` | `DOCKER_NETWORK` |
|---|---|---|
| _(unset)_ | `papaia` | `papaia-net` |
| `dev` | `papaia-dev` | `papaia-dev-net` |
| `stage` | `papaia-stage` | `papaia-stage-net` |

Two rules make this work:

1. **`--env` is a `setup`-only flag.** `start` and `stop` read the project name from the
   persisted `.env`; you select an environment by pointing them at its `--config-dir`.
2. **Every environment needs its own `--config-dir`.** Otherwise the second `setup`
   overwrites the first environment's generated state.

Give each stack its own bind address — add IP aliases to the host's primary interface — so two
environments can keep identical port numbers:

```bash
tools/papaia-ctl setup --env=dev \
  --config-dir=/srv/papaia-dev/config \
  --host-ip=192.168.1.102 --app-host=http://192.168.1.102

tools/papaia-ctl setup --env=stage \
  --config-dir=/srv/papaia-stage/config \
  --host-ip=192.168.1.103 --app-host=http://192.168.1.103
```

Afterwards, operate each one by its config directory:

```bash
tools/papaia-ctl start --config-dir=/srv/papaia-dev/config
tools/papaia-ctl stop  --config-dir=/srv/papaia-stage/config
```

An add-on runs in a Compose project of its own, whose name is part of its volume names. In a
named environment that is `papaia-<env>-<add-on>`, in the default one the add-on's name. An add-on
installed before core 1.16.2 keeps the project recorded in its `deployment.yaml` entry (`project`),
which is its bare name in a named environment too. If two installations on one host record the same
project, `addon start`, `addon stop` and `addon uninstall` refuse while containers of the other one
exist, and `start` leaves the add-on out. The message names those containers, which are removed when
that installation is gone, and otherwise the entry to change.

Remember that `PAPAIA_HOST` feeds the OIDC redirect URIs, and that
`OAUTH2_PROXY_COOKIE_SECURE` must match its scheme in every environment.

---

## Operations

Day-to-day operations — enabling modules, upgrading images, backups, resetting Keycloak — are
documented in [`docs/deployment.md`](docs/deployment.md).

The short version: edit `overlay/` or the profile list, then run `tools/papaia-ctl start`.
Moving to a newer release is `tools/papaia-ctl upgrade`; the config directory and everything
under `overlay/` survive untouched. To see what is running and whether the host is in shape,
use [`status`](#status) and [`doctor`](#doctor).

These are the same commands Fidonis runs when it operates an installation on a customer's
behalf. There is no separate operator edition and no privileged tooling behind the
published path — anything an operator can do to a papAIa installation is in this README.

## Troubleshooting

Common failure modes — OIDC redirect mismatches, cookie loops behind oauth2-proxy,
`host.docker.internal` resolution on Linux — are collected in
[`docs/troubleshooting.md`](docs/troubleshooting.md).

---

## Repository layout

```
[workspace root]/
├── papaia/                    ← this repo (read-only at deploy time)
│   ├── tools/
│   │   ├── papaia-ctl          # Bash dispatcher (setup · start · stop · upgrade · status · doctor · addon · …)
│   │   ├── deployment.template.yaml  # deployment.yaml template
│   │   ├── pyproject.toml      # ruff + pytest config for tools/lib
│   │   ├── lib/                # Python: cli.py · cli_addon.py · deployment.py · envtree.py
│   │   │                       #   secrets.py · resolve.py · addons.py · defaults.py · reporting.py
│   │   │                       #   compat.py · semver.py · render_core.py · gen_override.py
│   │   │                       #   backup.py · upgrade.py · migrations.py · common.py
│   │   │                       #   status.py · doctor.py
│   │   │                       #   distributed: topology.py · link.py · cluster.py · cluster_data.py
│   │   │                       #   nodes.py · executor.py · node_shell.py · cli_node.py
│   │   │   └── sh/             # Bash command libraries sourced by papaia-ctl
│   │   ├── schemas/            # JSON Schemas of `status --json` and `doctor --json`
│   │   ├── migrations/         # release migrations run by `papaia-ctl upgrade`
│   │   └── tests/              # pytest suite
│   ├── src/
│   │   ├── docker-compose.yml  # root compose — shared network + include list only
│   │   ├── .env.example        # all stack-wide variables (source of truth)
│   │   ├── infra/              # keycloak · nginx · oauth2-proxy · smtp-relay (optional, profile: smtp)
│   │   │                       # link-gateway (distributed installations only, not in the include list)
│   │   │                       # me (optional, profile: me) · connect (optional, profile: connect)
│   │   ├── ai/                 # librechat · litellm · localai · mcp-firecrawl · jinaai · rag
│   │   ├── manager/            # papaia-manager (optional, profile: manager)
│   │   └── services/           # searxng · firecrawl
│   └── docs/
│       ├── architecture.md               # full architecture specification
│       ├── configuration.md
│       ├── deployment.md
│       ├── troubleshooting.md
│       ├── distributed.md      # running on several machines
│       └── adr/                # Architecture Decision Records
│
├── papaia-addons/             ← add-on repos cloned alongside at a release tag (opt-in)
│   └── <name>/                # papaia-app.yaml + compose + integration fragments
│
└── papaia-config/             ← PAPAIA_CONFIG_DIR (generated, never committed)
    ├── deployment.yaml         # installation manifest
    ├── overlay/                # customer config overrides (highest merge layer)
    └── overrides/              # Compose overrides: generated ones start with a marker line
```

---

## Further reading

- [`src/README.md`](src/README.md) — Compose-level orchestration, service toggles,
  common commands.
- [`src/infra/keycloak/README.md`](src/infra/keycloak/README.md) — Realm contents,
  client list, external-IdP migration, secret rotation.
- [`src/ai/README.md`](src/ai/README.md) — Per-AI-service summary.
- [`docs/architecture.md`](docs/architecture.md) — Full
  architecture specification: 3-tier model, add-on contract, integration seams,
  deployment manifest schema.
- [`docs/configuration.md`](docs/configuration.md) — Environment variable reference.
- [`docs/compatibility.md`](docs/compatibility.md) — Compatibility matrix of core, manager and modules; signed suite bill of materials and `papaia-ctl suite verify`.
- [`docs/deployment.md`](docs/deployment.md) — Deployment guide and operations.
- [`docs/troubleshooting.md`](docs/troubleshooting.md) — Common failure modes.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — How to contribute.
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Expected behavior and how to report a violation.
- [`CHANGELOG.md`](CHANGELOG.md) — Release history.

---

## About Fidonis

papAIa is developed and maintained by **[Fidonis GmbH](https://www.fidonis.de)**.

Fidonis stands for technological sovereignty: bringing local, modular AI to mid-sized
companies — dependable, secure, and vendor-independent. papAIa is how that looks in
practice. Every component runs on infrastructure the customer controls, the model layer is
replaceable without touching anything above it, and the whole stack can be taken over,
audited, or moved elsewhere without asking anyone's permission.

Fidonis operates papAIa for customers who would rather not run it themselves, and builds
the first-party add-ons and the custom integrations that connect it to a company's existing
systems. Either way it is the same artifact from this repository — the difference is who
runs it, not what is installed.

The stack is MIT-licensed and free to use, extend and self-host, with or without Fidonis.
See [LICENSE](LICENSE) for the code and [TRADEMARK.md](TRADEMARK.md) for the rules covering
the papAIa and Fidonis names.

**[www.fidonis.de](https://www.fidonis.de)**

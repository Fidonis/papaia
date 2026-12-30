# Deployment

> **Status:** Draft — to be expanded.

## Local development

```bash
git clone --branch v1.16.0 https://github.com/Fidonis/papaia.git
cd papaia
tools/papaia-ctl setup   # interactive bootstrap
tools/papaia-ctl start   # materialises .env files, renders config, starts the stack
```

`setup` is a one-shot, idempotent bootstrap: it seeds an external config directory
(`$PAPAIA_CONFIG_DIR`, default a `papaia-config` directory next to the checkout), generates
every secret, derives the OIDC issuer and per-service hostnames from `PAPAIA_HOST` /
`AUTH_HOST`, and renders the Keycloak realm import with secrets already baked in. Re-running
it reuses every previously-resolved value (sticky) and only refreshes the rendered config —
safe to run again at any time.

`tools/papaia-ctl stop` pauses all core containers (containers kept, volumes untouched);
`tools/papaia-ctl stop --clean-up` removes them (volumes untouched).

The complete command and flag reference lives in the root README, under
[papaia-ctl reference](../README.md#papaia-ctl-reference) — it is the single source of truth
and is not duplicated here.

## Operations

### Selective module enable / disable

`src/docker-compose.yml` aggregates services via `include:`, and every service declares a
Compose `profile`. A service starts only when its profile is active.

To change the active set permanently, edit `COMPOSE_PROFILES` in
`$PAPAIA_CONFIG_DIR/.env` and restart:

```bash
tools/papaia-ctl start
```

> Do **not** edit `src/.env` — every `start` overwrites the checkout's `.env` files from the
> config directory, so changes there are silently discarded.

To override the profile set for a single run without touching any file:

```bash
tools/papaia-ctl start --profiles=keycloak,librechat,litellm
```

The `localai`, `web-search`, `rag`, `smtp`, `voice` and `knowledge-map` profiles have
dedicated setup flags (`--local-ai` / `--no-local-ai`, `--web-search` / `--no-web-search`,
`--rag` / `--no-rag`, `--smtp` / `--no-smtp`, `--voice` / `--no-voice`,
`--knowledge-map` / `--no-knowledge-map`), which also keep `deployment.yaml` in sync. Prefer those over
hand-editing. `--smtp` needs the mail server, the sender address and, for a server with a
login, the password in `PAPAIA_SMTP_PASSWORD`; see
[Outbound mail](../README.md#outbound-mail).

With `localai` enabled, setup additionally asks which accelerator image to install and
detects what the host supports. `--localai-variant=cpu|nvidia-cuda-12|nvidia-cuda-13|intel|
hipblas|vulkan|auto` answers that question non-interactively. The GPU images need the host
drivers — and, for NVIDIA, the NVIDIA Container Toolkit — to be installed beforehand; the
stack does not provide them. See the README's *GPU acceleration for LocalAI*.

### Upgrading to a new release

Image tags are pinned directly in each service's `docker-compose.yml` (for example
`src/infra/keycloak/docker-compose.yml`), so a new set of images comes with a new release of
the repository. LocalAI's accelerator variants follow along automatically: only the variant
is stored in the config dir, and the tag is recomposed from the compose pin on every render.
The supported upgrade path is:

```bash
tools/papaia-ctl upgrade --dry-run --version=1.9.0                 # 1. see every stage
tools/papaia-ctl upgrade --version=1.9.0                           # 2. upgrade
tools/papaia-ctl upgrade --finalize -y                             # 3. keep it (optional)
```

`upgrade` checks the active add-ons against the target release and its suite matrix, makes a
one-off rollback key for the run, takes restore point R0 (encrypted to the backup recipients
and to the rollback key) and switches the write lock on, stops the
stack, moves the checkout to the release tag, runs the migration scripts the release ships
with, re-renders the configuration and starts the stack again. Then the module stages run
(Me, Data, Studio, Flow, Assistant, each from the checkout given with `--addon-path`), and
the write lock ends. Customer overrides under `$PAPAIA_CONFIG_DIR/overlay/` survive
untouched. Use `--dry-run` first to see the target version, the migrations and every stage.

What a release needs from the operator beyond its migrations comes as change manifests
(`changes/<x.y.z>.yaml` of the core and of each add-on). Stage 0 lists their entries
between the installed and the target version and asks for the answers before R0: an
acknowledgement of information and known gaps, yes or no for optional features (default
no). Unattended runs answer with `--answers=FILE` (`papaia.upgrade-answers/1`, keys
`<component>/<entry id>`):

```yaml
format: papaia.upgrade-answers/1
core/core.guided-upgrades: ack
paperless/paperless.events: "no"
```

The answers are recorded in `$PAPAIA_CONFIG_DIR/changes/answers.json` and audited. A
required action the operator has to do by hand is shown with its steps once the stage
with its new code is over, and the upgrade waits before the next stage with the write lock
on (an action that writes through a module waits after `finish`). `papaia-ctl upgrade
--resume` runs only the open checks and then continues; `doctor upgrade_changes` fails
until they pass. See README, `upgrade`, *Change manifests*; upgrades started from 1.13.0 or
newer walk through the manifests.

If a stage fails, the upgrade stops, keeps the write lock and names the way back in one
command, `papaia-ctl rollback -y`: it checks out the previous tag, restores R0 with the
rollback key (no operator key needed), ends the write lock and runs `doctor`. Back to a release
before 1.16.0 it can end with exit 3 and `erasure probe failed` although the data is back; it
says so before it asks ([lifecycle.md](lifecycle.md#the-journals-of-the-core)). The steps one by
one are printed as well: check out its tag, restore R0, `upgrade --release-lock -y`. The
rollback key is deleted with `upgrade --finalize -y`, otherwise 72 hours after the upgrade
finished (`PAPAIA_ROLLBACK_WINDOW_HOURS`, 24 to 168); after that `rollback` needs
`--identity`. With `--no-rollback-key` the upgrade checks the operator's backup key
(`--identity`) in stage 0 instead. Downgrades are not offered. See the
[README](../README.md#upgrade) for stages, the write lock, the rollback key and the backup
key.

The first upgrade into the release with staged upgrades starts from the installed release
(1.9.0 or earlier), so its first phase is the old one: `upgrade --version=X.Y.Z -y`, without
`--identity`. That phase takes a restore point but checks no backup key and takes no write
lock before the checkout moves. The target's second phase takes the restore point over as
R0, switches the write lock on and runs the remaining stages; the modules stay at their
versions and are upgraded afterwards with `addon upgrade`. Do not pass `--no-backup` on this
run: without a restore point the second phase stops before any migration and names the way
back.

#### Studio, Flow and the assistant on the way to 1.16.0

Suite 1.16.0 lists papaia Studio 0.3.0, Flow 0.3.0 and the assistant 0.2.0; suites 1.12.0 to
1.15.0 list none of them. While Studio 0.2.0, Flow 0.1.0 or the assistant 0.1.0 is active,
`upgrade --version=1.16.0` stops at stage 0, before any change. It names each of them, here Flow
and the assistant:

```
ERROR: The target core does not accept these add-ons (nothing has been changed): papaia-flow:
'papaia-flow' 0.1.0 is not in the suite matrix for core 1.16.0: allowed >=0.3.0,<0.4.0 (suite
1.16.0); papaia-assist: 'papaia-assist' 0.1.0 is not in the suite matrix for core 1.16.0: allowed
>=0.2.0,<0.3.0 (suite 1.16.0). Pass a newer checkout with --addon-path=NAME=DIR, or --force to
stop them.
```

The options do not help here: `--addon-path` and `--force`, which the message names, do not get
past the later checks of stage 0, `--accept-unlisted-images` never accepts an image of a
repository the target lists, and the new versions need core 1.16.0, so `addon upgrade` cannot
install them on 1.15.0 first. Take them out of the installation, upgrade the core, and
install the new versions. Their settings
(`$PAPAIA_CONFIG_DIR/addons/<name>/.env`) and their volumes stay in place throughout; do not use
`addon uninstall --purge-data`, which deletes both.

```bash
# On 1.15.0. The removed add-ons are not available from here until the last step.
tools/papaia-ctl backup                                              # 1. holds them, still active
tools/papaia-ctl addon stop papaia-assist --clean-up                 # 2. the assistant first: it uses Flow
tools/papaia-ctl addon remove papaia-assist
tools/papaia-ctl addon stop papaia-studio --clean-up
tools/papaia-ctl addon remove papaia-studio
tools/papaia-ctl addon stop papaia-flow --clean-up
tools/papaia-ctl addon remove papaia-flow
tools/papaia-ctl upgrade --version=1.16.0 --dry-run                  # 3. every stage, nothing changed
tools/papaia-ctl upgrade --version=1.16.0
# On 1.16.0.
tools/papaia-ctl addon install papaia-flow --path=<flow-0.3.0>/deploy/papaia-addon       # 4.
tools/papaia-ctl addon start papaia-flow
tools/papaia-ctl addon install papaia-studio --path=<studio-0.3.0>/deploy/papaia-addon
tools/papaia-ctl addon start papaia-studio
tools/papaia-ctl addon start papaia-flow                             # again: joins Studio's network
tools/papaia-ctl addon install papaia-assist --path=<assist-0.2.0>/deploy/papaia-addon
tools/papaia-ctl addon start papaia-assist
tools/papaia-ctl realm sync
tools/papaia-ctl doctor
```

- Remove and install only what you had. Without Studio, the second start of Flow is not needed.
  `addon stop --clean-up` removes the containers and networks of the add-on, never its volumes.
- None of the three needs `--accept-unlisted-images` on 1.16.0. papaia Data stays outside the suite.
  Its images pass while the acceptance given at its installation covers them; where stage 0
  names Data, pass `--accept-unlisted-images=papaia-data` to both `upgrade` calls. After the
  upgrade, confirm Data's files on the host, whether or not stage 0 named it: until then the core
  withholds the module ([architecture](architecture.md), "Names of the suite"). Run
  `papaia-ctl addon install papaia-data --accept-unlisted-images`, then
  `papaia-ctl addon start papaia-data`. While Data
  0.1.0 is active, the workplace shows no start page widgets of any module: its catalog reader
  is older than they are, so the core leaves them out and the render says so.
- `addon install` keeps the values of the existing `.env`, moves the images it names to the new
  version and adds new keys. It names keys that still hold `CHANGE_ME`; fill them before
  `addon start`. The assistant 0.2.0 asks for `PAPAIA_ASSIST_NOTIFY_OWNER` and
  `PAPAIA_ASSIST_NOTIFY_DEPUTY`, the user ids of the two persons who answer for its account;
  delete `PAPAIA_ASSIST_NOTIFY_CLIENT_SECRET`, which it no longer reads: with `CHANGE_ME` in
  it, the realm sync still leaves the assistant out.
- Studio: never empty or change a `PAPAIA_STUDIO_*_KEY` that is in use; Studio cannot read its
  stored data without it. Read "Before the upgrade to 0.3" in Studio's
  `docs/operations/upgrades.md` before step 1: approvals, roles and connected chat clients behave
  differently from 0.3.0 on.
- The restore point `upgrade` takes (R0) is made while the add-ons are inactive, and the new
  versions migrate their databases at the first start. `rollback` deletes the volumes of every
  active add-on R0 does not hold: once the new versions are installed, it removes their data. The
  way back to Studio 0.2.0, Flow 0.1.0 and the assistant 0.1.0 with their data is therefore the
  backup of step 1; keep it until the new versions have proved themselves.

#### Paperless before 3.2.0 on the way to 1.16.0

An active Paperless add-on 3.1.0 or older (papaia-addons 1.6.0 and older) stops the same upgrade at
stage 0, before any change: it pins `postgres:18.7` with an earlier digest, and the bill of
materials of 1.16.0 lists that tag with the digest the current add-ons run.
`--accept-unlisted-images` does not accept an image of a repository the target lists. Move the
add-on to 3.2.0 (papaia-addons 1.7.0) while the core is still 1.15.0, then upgrade the core:

```bash
# On 1.15.0.
tools/papaia-ctl backup --only=addon:paperless
tools/papaia-ctl addon upgrade paperless --path=<papaia-addons-1.7.0>/paperless
tools/papaia-ctl upgrade --version=1.16.0 --dry-run
tools/papaia-ctl upgrade --version=1.16.0
# On 1.16.0, when wanted: Paperless 3.3.0 of papaia-addons 1.8.0 needs this core.
tools/papaia-ctl addon upgrade paperless --path=<papaia-addons-1.8.0>/paperless
```

Read the upgrade notes of the add-on first. Paperless 3.2.0 passes stage 0.

To pin a single service to a different tag ahead of a release, edit the `image:` line in that
service's compose file and run `tools/papaia-ctl start`.

### Resetting Keycloak

The realm import only runs on Keycloak's **first** start. To force a re-import — after editing
the realm template, for example — the Keycloak database volume must be removed:

```bash
tools/papaia-ctl stop --clean-up
docker volume rm papaia_keycloak-postgresql
tools/papaia-ctl start
```

The volume is prefixed with `COMPOSE_PROJECT_NAME`, so a stack created with `--env=dev` uses
`papaia-dev_keycloak-postgresql` instead.

> This wipes every user, client secret, and role created through the Keycloak admin UI. Back
> them up first if they matter.

### Local inference on an Apple Silicon Mac

With Docker Desktop on an Apple Silicon Mac, LocalAI can run as a process on the Apple GPU
instead of a CPU-only container (`setup --localai-runtime=native`). `start` installs the
pinned LocalAI release below `$PAPAIA_WORKSPACE_DIR/localai/<project>` and runs it as a
launchd job of the logged-in user (`de.fidonis.papaia.<project>.localai`); there is no
manual step. `stop` unloads and disables the job, so LocalAI stays off after a restart until
the next `start`; `upgrade` swaps the binary through its `stop` and `start`; `uninstall`
removes the job (`--clean-up` also the models). LocalAI logs to
`$PAPAIA_WORKSPACE_DIR/localai/<project>/logs/localai.log`, and
`launchctl print gui/$(id -u)/de.fidonis.papaia.<project>.localai` shows the job.
`doctor` reports both as `localai_native`. Keep the workspace and `--config-dir` outside
`~/Documents`, `~/Desktop` and `~/Downloads`: macOS may deny a launchd job access there, and
`setup` warns. Going back with `setup --localai-runtime=container` removes the job.
Details, the limits and the way back to the container are in the README under
[Native LocalAI on Apple Silicon](../README.md#native-localai-on-apple-silicon), the decision
in [ADR 0012](adr/0012-serve-local-inference-on-apple-silicon-through-a-native-localai.md).

Migration: an existing Mac installation stays on `container`. Switching to `native` does not
move the models of the `localai-models` volume; the init job downloads them again.

### Health check and diagnostics

```bash
tools/papaia-ctl status                  # what each module of the core is doing
tools/papaia-ctl status --addons         # ... including the active add-ons
tools/papaia-ctl doctor                  # is the host in shape? exit 2 if a check fails
tools/papaia-ctl doctor --skip=dns,certs # on a host without internet access
```

Both are read-only. `status` is cheap and also available as `--json`; `doctor` is the check
to run before `setup` and `upgrade`, or whenever something seems wrong. Besides Docker, disk,
ports and certificates it reports host memory, CPU load, the GPU of a LocalAI GPU variant
or the native LocalAI of a Mac,
clock synchronization, what Docker's data takes and, with the mail relay on, whether the mail
server answers and how many messages wait in the relay's queue. The check list, the thresholds and the JSON formats are documented in the
README, under
[`status`](../README.md#status) and [`doctor`](../README.md#doctor).

### Backup and restore

```bash
tools/papaia-ctl backup                             # config dir + all core and add-on volumes
tools/papaia-ctl backup --retention-period-days=14  # additionally prune anything older
tools/papaia-ctl backup --only=addon:paperless      # only one add-on's volumes and data directories
tools/papaia-ctl restore --list                     # show the available restore points
tools/papaia-ctl restore                            # restore the most recent one
tools/papaia-ctl backup-delete --restore-point=ID   # delete one restore point (repeatable)
```

Backups run hot — containers are not stopped. Each archive is taken with its writers briefly
paused, so a database volume is not copied mid-transaction. With the `manager` profile enabled, the
Backup page of [papaia-manager](../README.md#papaia-manager) can run `backup` on a schedule with a
configurable retention, so the host needs no cron job.

Every run writes a timestamped subdirectory of `$PAPAIA_BACKUP_DIR` and records it in
`backup.yaml` next to it; `backup.log` in the same directory keeps the result of every backup and
restore. `backup-delete --restore-point=ID` removes a specific restore point (the snapshot
directory and its catalogue entry) when the age-based retention of `backup` is too blunt. A
backup narrowed with `--only` is a restore point for that part alone (`restore --list` shows
its scope); bring it back with `restore-scoped --only=...`. See the
[README](../README.md#backup) for the full flag reference.

`$PAPAIA_CONFIG_DIR` is the single source of truth for all generated state — secrets, rendered
configs, the Keycloak realm, and `deployment.yaml`. Backing up that directory plus the named
Docker volumes captures the entire installation, which is exactly what `papaia-ctl backup` does.

### Clearing a LibreChat user's history

```bash
tools/papaia-ctl librechat clear-history trainee@example.org --dry-run      # counts only
tools/papaia-ctl librechat clear-history trainee@example.org                # asks, then deletes
tools/papaia-ctl librechat clear-history trainee@example.org --before=2026-06-01 -y
```

Resets a shared, training or test account before its next use: conversations, messages, their
files and shared links go; the account, its agents, prompts and MCP connections stay, and so do
its memories. It needs the
running stack and cannot be undone except by restoring a backup, which brings back the data of
every user. See the [README](../README.md#librechat-clear-history) for the details.

### Clearing a person's history in the workplace

```bash
tools/papaia-ctl work clear-history trainee@example.org --dry-run      # counts only
tools/papaia-ctl work clear-history trainee@example.org                # asks, then deletes
tools/papaia-ctl work clear-history trainee@example.org --before=2026-06-01 -y
```

The same for the workplace (profile `work`): conversations with their messages, files and tool
results go; the account, its settings, connections, mail accounts and analyses stay. It needs
the running workplace, papaia-work 0.6.0 or later and the bundled Keycloak on the controller. See the
[README](../README.md#work-clear-history) for the details. A retention period for all accounts is
`WORK_RETENTION_DAYS` in `$PAPAIA_CONFIG_DIR/infra/work/.env`
([configuration](configuration.md)).

## Server deployment

<!-- TODO: host hardening, systemd unit, log rotation -->

For TLS termination, see the root README:
[External reverse proxy](../README.md#external-reverse-proxy) covers the bundled Nginx Proxy
Manager as well as working Caddy and nginx configurations for an upstream proxy.
[Multi-environment setup](../README.md#multi-environment-setup) covers running dev, stage, and
demo stacks on a single host.

## CI/CD

<!-- TODO: GitHub Actions pipelines (CI lint, release-drafter); future deploy workflows -->

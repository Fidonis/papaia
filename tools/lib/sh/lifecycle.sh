# shellcheck shell=bash
# papaia-ctl — core lifecycle commands: start / stop / uninstall.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# "single" or "distributed", without Python: a single-node installation has no
# `topology:` block in deployment.yaml, and every lifecycle command asks this first.
# A block that says anything but single is handed to Python, which validates it.
_topology_mode() {
    local manifest="$CONFIG_DIR/deployment.yaml"
    if [ ! -f "$manifest" ] || ! grep -q '^topology:' "$manifest"; then
        printf 'single'
        return 0
    fi
    local mode
    if ! mode="$(py_cli topology-mode)"; then
        return 3
    fi
    printf '%s' "${mode%$'\r'}"
}

# A distributed installation is locked while an upgrade has not finished and while a node
# runs another release than this checkout: everything that changes it waits for `upgrade`.
# The upgrade itself sets UPGRADE_IN_PROGRESS for the commands it runs.
_cluster_require_unlocked() {
    [ "${UPGRADE_IN_PROGRESS:-0}" = "1" ] && return 0
    py_cli cluster-lock || exit 2
}

# Run docker compose start/stop/up/down on every active addon. Goes through
# _addon_compose (addon.sh) so teardown uses the same project name and env files
# as bring-up -- a templated `networks.*.name` otherwise resolves to its bare
# fallback here and leaves the per-deployment bridge orphaned. An add-on whose Compose
# project belongs to another installation on this host is named and left alone.
# $1 = compose verb ("stop" or "down"), rest = extra docker compose flags
_addon_compose_all() {
    local verb="$1"; shift
    local -a extra=("$@")
    local addon_name addon_path
    while IFS= read -r addon_name; do
        [ -z "$addon_name" ] && continue
        if ! _addon_require_own "$addon_name"; then
            warn "  addon $addon_name: no 'docker compose $verb', its containers are not of this installation"
            continue
        fi
        addon_path="$(_addon_path "$addon_name")"
        info "  addon $addon_name: docker compose $verb"
        _addon_compose "$verb" "$addon_name" "$addon_path" ${extra[@]+"${extra[@]}"}
    done < <(py_cli active-addons 2>/dev/null)
}

# The volumes a command that deletes data has to look at (lib/purge_volumes.py), one
# `DROP|KEEP|LEFT|NOTE|SKIP<TAB>name<TAB>reason` per line. Fails when that cannot be told: never
# "none". $@ = --name=ADDON for an add-on, --profiles=LIST or nothing for the core.
_purge_plan() {
    local listing
    listing="$(docker volume ls --format "{{.Label \"com.docker.compose.project\"}}"$'\t'"{{.Name}}" \
        < /dev/null)" || return 1
    py_cli purge-volumes "$@" <<< "$listing" | tr -d '\r'
}

# Whether `down -v` would take more than what is to go. $1 = the output of _purge_plan.
_purge_spares() {
    grep -qE '^(KEEP|LEFT|SKIP)' <<< "$1"
}

# After `docker compose down`: delete the volumes that are still there, each by its exact
# name, and name every one that stays. Returns 3 when the data may not all be gone.
# $@ as for _purge_plan.
_purge_volumes() {
    local plan kind name why left=0
    if ! plan="$(_purge_plan "$@")"; then
        error "Cannot tell which volumes are left (see above); their data may still be there."
        return 3
    fi
    while IFS=$'\t' read -r kind name why; do
        case "$kind" in
            DROP)
                if docker volume rm "$name" < /dev/null > /dev/null; then
                    info "Removed volume $name."
                    continue
                fi
                why="Docker did not remove it (reason above); after that: docker volume rm $name" ;;
            KEEP) ;;
            LEFT|NOTE)
                warn "Volume $name was left alone: $why."
                continue ;;
            *) continue ;;
        esac
        left=1
        error "Volume $name is still there with its data: $why."
    done <<< "$plan"
    [ "$left" -eq 0 ] || return 3
}

# Guard for every profile-restricted compose call.
#
# A profile subset that disables a hard `depends_on` target makes the project
# invalid. `docker compose stop`/`down` do not abort on that -- they fall back to
# project-name-only mode and derive their target set from the running containers
# of the project, so a scoped stop silently becomes a whole-stack stop. Resolve
# the selection up front and refuse rather than hand compose a project it will
# reinterpret.
#
# $1 = profile list, $2 = env file, rest = the `-f` args of the real call
_require_profiles_resolve() {
    local profiles="$1" env_file="$2"; shift 2
    local -a files=("$@")
    local services status=0
    services="$(COMPOSE_PROFILES="$profiles" docker compose ${files[@]+${files[@]+"${files[@]}"}} \
        --env-file "$env_file" config --services 2>&1)" || status=$?

    if [ "$status" -ne 0 ]; then
        error "Profiles '$profiles' do not resolve to a valid compose project:"
        error "  $services"
        error "A service in these profiles depends on a service outside them. Add the"
        error "missing profile to --profiles, or mark that dependency 'required: false'."
        exit 2
    fi
    if [ -z "$services" ]; then
        error "Profiles '$profiles' match no service. Check the profile names against"
        error "COMPOSE_PROFILES in $env_file."
        exit 2
    fi
}

# A `--profiles` list of `start` or `stop`, completed by the profiles that belong to web
# search (docs/web-search.md), each name once:
# - `web-search` takes the workplace's search server with it, and what only the chat needs.
# - `librechat-websearch` without `librechat` is web search as a whole, the name up to 1.15
#   that papaia-manager up to 1.13 passes.
# - `librechat` takes `librechat-websearch` with it while that profile is on.
# A `start` adds what is on in this installation and nothing else: a part that is off has
# no certificate and no allow list. `stop` takes every part, on or off.
# $1 = the list, $2 = the root .env of the installation, $3 = "start" or "stop".
_complete_profiles() {
    local list="$1" env_file="$2" action="${3:-start}" name search=0
    [ -n "$list" ] || return 0
    local wanted=",$list," on=""
    [ -f "$env_file" ] && on="$(grep -E '^COMPOSE_PROFILES=' "$env_file" | tail -n 1 | tr -d ' \r"' | tr -d "'")"
    on=",${on#COMPOSE_PROFILES=},"
    local -a extra=()
    case "$wanted" in
        *,librechat,*)
            case "$on" in *,librechat-websearch,*) extra+=(librechat-websearch) ;; esac ;;
        *,librechat-websearch,*)
            extra+=(web-search)
            search=1
            # Web search without the chat: a `start` under the old name leaves the chat's
            # part out.
            case "$action:$on" in
                start:*,librechat-websearch,*) ;;
                start:*,web-search,*) wanted="${wanted//,librechat-websearch,/,}" ;;
            esac ;;
    esac
    case "$wanted" in *,web-search,*) search=1 ;; esac
    if [ "$search" -eq 1 ]; then
        for name in web-search-mcp librechat-websearch; do
            case "$action:$on" in stop:*|*,"$name",*) extra+=("$name") ;; esac
        done
    fi
    for name in ${extra[@]+"${extra[@]}"}; do
        case "$wanted" in *",$name,"*) ;; *) wanted="$wanted$name," ;; esac
    done
    wanted="${wanted#,}"
    printf '%s' "${wanted%,}"
}

# Docker Desktop drops the bind-mount proxy paths of a stopped container, and `up` would
# start that container with its old mount source. Only a new container gets a valid one.
_stopped_containers_go_stale() {
    [ "$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || true)" = "Docker Desktop" ]
}

# Without a terminal, Compose prints one line per progress event of every layer it pulls.
# papaia-manager reads a fixed tail of its runner logs, and a pull of new images would push
# the opening lines of a start, upgrade or restore out of it. A terminal keeps the progress
# bars; errors of a failed pull still reach stderr either way.
_pull_quietly() {
    [ ! -t 2 ]
}

# The core compose overrides `start` uses, in CORE_OVERRIDES as `-f <file>` pairs: every
# override whose external networks exist. Overrides declare add-on networks as
# external: true; until the add-on has started, its network does not exist and
# `docker compose up` would fail, so such an override is left out until the next start.
# $1 = "warn" to name each override left out, anything else to stay quiet.
CORE_OVERRIDES=()
_core_overrides() {
    local mode="${1:-quiet}" f net_name nets_missing
    CORE_OVERRIDES=()
    [ -d "$CONFIG_DIR/overrides" ] || return 0
    for f in "$CONFIG_DIR"/overrides/docker-compose.*.override.yml; do
        [ -f "$f" ] || continue
        nets_missing=0
        while IFS= read -r net_name; do
            [ -z "$net_name" ] && continue
            docker network inspect "$net_name" >/dev/null 2>&1 || { nets_missing=1; break; }
        done < <(py_cli override-external-nets --file="$f" 2>/dev/null)
        if [ "$nets_missing" -eq 0 ]; then
            CORE_OVERRIDES+=(-f "$f")
        elif [ "$mode" = "warn" ]; then
            warn "Addon not running — skipping override: $(basename "$f")"
        fi
    done
    f="$(_core_journal_override)"
    [ -z "$f" ] || CORE_OVERRIDES+=(-f "$f")
    f="$(_core_gateway_override)"
    [ -z "$f" ] || CORE_OVERRIDES+=(-f "$f")
}

# The override of agentgateway (lib/agentgateway.py), by name like the journal's: a
# checkout of a release without agentgateway must not load it after a downgrade, because
# it extends services that release does not have.
_core_gateway_override() {
    local file="$CONFIG_DIR/overrides/agentgateway.compose.yml"
    [ ! -f "$file" ] || printf '%s\n' "$file"
}

# The override of the core's erasure journal (lib/core_journal.py), by name: it is not
# among the files an older release loads. Printed when it is there, unless this checkout's
# papaia-work is known to keep no journal.
_core_journal_override() {
    local file="$CONFIG_DIR/overrides/core-erasure-journal.compose.yml"
    [ -f "$file" ] || return 0
    if py_cli core-journal-unsupported > /dev/null 2>&1; then
        return 0
    fi
    printf '%s\n' "$file"
}

# Internal to one command, never stored: the release key fingerprint of the installed
# core while the target of an upgrade is checked, and the correlation id both phases
# of an upgrade write their audit rows under. Set by upgrade.sh.
IMAGES_ANCHOR="${IMAGES_ANCHOR:-}"
IMAGES_CORRELATION_ID="${IMAGES_CORRELATION_ID:-}"
# --test-trust-anchor=FILE of this one command (lib/sh/trust.sh sets it from the command
# line); never taken from the environment.
TEST_TRUST_ANCHOR=""

# Refuse to go on unless every image the installation is about to run is listed with its
# digest in the signed bill of materials of the core tree $2 and signed with its key
# (lib/images.py). The images it does not run (other profiles, the link gateway on one
# host) are not checked; a later command that runs them checks them then.
# $1 = command (start, upgrade, addon-start, ...), $2 = core tree,
# $3 = core image list file (what Compose lists for `up`) or empty,
# $4 = what else of the tree $2: 0 nothing, 1 every image the tree pins (all profiles and
# variants: a distributed installation, whose services start on other nodes), installed
# the images this installation runs from the tree (its profiles and variants: the target
# of an upgrade on one host, whose env files do not exist yet, so Compose cannot list them),
# $5 = 1 for --insecure-images (this command only, never stored), rest = extra flags,
# among them one --addon-images=NAME=FILE per add-on (see _addon_image_flags)
_verify_images() {
    local command="$1" root="$2" list="$3" tree="$4" insecure="$5"
    shift 5
    local -a flags=(--command="$command" "$@")
    [ "$insecure" -eq 1 ] && flags+=(--insecure-images)
    [ -n "$list" ] && flags+=(--images-file="$list")
    case "$tree" in
        1) flags+=(--from-checkout) ;;
        installed) flags+=(--as-installed) ;;
    esac
    [ -n "$IMAGES_ANCHOR" ] && flags+=(--anchor-fingerprint="$IMAGES_ANCHOR")
    [ -n "${TEST_TRUST_ANCHOR:-}" ] && flags+=(--test-trust-anchor="${TEST_TRUST_ANCHOR:-}")
    [ -n "$IMAGES_CORRELATION_ID" ] && flags+=(--correlation-id="$IMAGES_CORRELATION_ID")
    local rc=0
    info "Checking image digests and signatures against the bill of materials..."
    if [ "$root" = "$REPO_ROOT" ]; then
        py_cli image-verify ${flags[@]+"${flags[@]}"} || rc=$?
    else
        _py_cli_at "$root" image-verify ${flags[@]+"${flags[@]}"} || rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        error "Image check failed; no container was started."
        exit 2
    fi
}

# One image list per active add-on, for a check of everything `start --addons` (or an
# upgrade) runs: ADDON_IMAGE_FLAGS gets one --addon-images=NAME=FILE per add-on, so an
# image accepted outside the bill of materials counts for its own add-on only;
# ADDON_IMAGE_FILES the files, removed by _addon_image_files_remove. Uses the add-on
# helpers of addon.sh. ADDON_IMAGE_MOVED holds NAME=DIR of the add-ons an upgrade moves
# (--addon-path): their list also holds what the version at DIR starts, listed as
# `addon upgrade` lists it.
ADDON_IMAGE_FLAGS=()
ADDON_IMAGE_FILES=()
ADDON_IMAGE_MOVED=()
_addon_image_flags() {
    local addon_name addon_path list moved
    ADDON_IMAGE_FLAGS=()
    ADDON_IMAGE_FILES=()
    while IFS= read -r addon_name; do
        [ -z "$addon_name" ] && continue
        addon_path="$(_addon_path "$addon_name")"
        list="$(mktemp)"
        ADDON_IMAGE_FILES+=("$list")
        _addon_image_list "$addon_name" "$addon_path" "$list"
        for moved in ${ADDON_IMAGE_MOVED[@]+"${ADDON_IMAGE_MOVED[@]}"}; do
            [ "${moved%%=*}" = "$addon_name" ] || continue
            # In a subshell: a listing that fails ends there, and the way on is named here.
            if ! ( _addon_upgrade_image_list "$addon_name" "${moved#*=}" "$list" ); then
                error "To upgrade the core without it, leave --addon-path=$addon_name=DIR out and run"
                error "'papaia-ctl addon upgrade $addon_name --path=DIR' afterwards."
                exit 2
            fi
        done
        ADDON_IMAGE_FLAGS+=(--addon-images="$addon_name=$list")
    done < <(py_cli active-addons 2>/dev/null)
}

_addon_image_files_remove() {
    local f
    for f in ${ADDON_IMAGE_FILES[@]+"${ADDON_IMAGE_FILES[@]}"}; do
        rm -f "$f"
    done
    ADDON_IMAGE_FILES=()
}

# Append the images compose starts for the core to the list file $1: the profiles
# ($2, or the env file's COMPOSE_PROFILES when empty) of the core project the arguments
# that follow describe (CORE_COMPOSE_ARGS), exactly as `up` gets them.
_core_image_list() {
    local out="$1" profiles="$2"
    shift 2
    if ! (
        if [ -n "$profiles" ]; then export COMPOSE_PROFILES="$profiles"; fi
        docker compose "$@" config --images
    ) >> "$out"; then
        error "Could not list the images to check. Nothing was started."
        exit 2
    fi
}

# Print the core override files `start` uses, one per line. An override that declares
# add-on networks as external is skipped while such a network does not exist yet;
# with $1 = 1 (--addons) the networks of the active add-ons count as present, because
# their start in the same command creates them. The image check and `up` use this
# one list, so the checked set is the started set.
_core_override_files() {
    local with_addons="$1" f net_name
    [ -d "$CONFIG_DIR/overrides" ] || return 0
    local -a coming=()
    if [ "$with_addons" -eq 1 ]; then
        while IFS= read -r net_name; do
            [ -n "$net_name" ] && coming+=("$net_name")
        done < <(py_cli addon-networks 2>/dev/null)
    fi
    for f in "$CONFIG_DIR"/overrides/docker-compose.*.override.yml; do
        [ -f "$f" ] || continue
        local nets_missing=0
        while IFS= read -r net_name; do
            [ -z "$net_name" ] && continue
            case " ${coming[*]+${coming[*]}} " in *" $net_name "*) continue ;; esac
            docker network inspect "$net_name" >/dev/null 2>&1 || { nets_missing=1; break; }
        done < <(py_cli override-external-nets --file="$f" 2>/dev/null)
        if [ "$nets_missing" -eq 0 ]; then
            printf '%s\n' "$f"
        else
            warn "Addon not running — skipping override: $(basename "$f")"
        fi
    done
    _core_journal_override
    _core_gateway_override
}

# The arguments of a core Compose call as `start` passes them, in CORE_COMPOSE_ARGS: the
# compose file, the core overrides of _core_override_files and the env file, whose
# COMPOSE_PROFILES are the installation's profiles. A call that starts or lists a subset of
# the services of a running stack takes the same arguments: given fewer files, Compose sees
# another definition of a core network (with PAPAIA_SUBNET_POOL, the address block of the
# subnet-pool override is missing) and recreates it under the services still using it.
# $1 = 1 when the add-ons start in the same command, so their networks count as present.
CORE_COMPOSE_ARGS=()
_core_compose_args() {
    local with_addons="${1:-0}" override_file
    CORE_COMPOSE_ARGS=(-f "$COMPOSE_FILE")
    while IFS= read -r override_file; do
        [ -n "$override_file" ] && CORE_COMPOSE_ARGS+=(-f "$override_file")
    done < <(_core_override_files "$with_addons")
    CORE_COMPOSE_ARGS+=(--env-file "$REPO_ROOT/src/.env")
}

# `me-web` reads the CA of a module (`personal-settings/module-ca/<module>.pem`, which
# `pki-issue` copies after it issued, lib/me_area.py) once, when it first calls the module,
# and keeps it while it runs. On one host, a running me-web that started before
# `module-ca/` last changed is restarted, so the CA of a module started, upgraded or renewed
# since is trusted without a manual restart (Fidonis/papaia#746). The same container starts
# again: its image and definition are unchanged and need no check. Idempotent (a restarted
# me-web started after the change), never fatal: a failure names the restart by hand.
_me_web_reload_module_ca() {
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    _core_overrides quiet
    local -a core_args=(-f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}
        --env-file "$REPO_ROOT/src/.env")
    local container started rc=0
    container="$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running \
        --quiet me-web 2>/dev/null)" || return 0
    container="${container%%$'\n'*}"
    [ -n "$container" ] || return 0
    started="$(docker inspect --format '{{.State.StartedAt}}' "$container" 2>/dev/null)" \
        || return 0
    py_cli me-module-ca-due --started-at="$started" || rc=$?
    [ "$rc" -eq 0 ] || return 0
    info "Restarting me-web: the CA of a module in Mein Bereich changed"
    if ! docker compose ${core_args[@]+"${core_args[@]}"} restart me-web; then
        warn "me-web did not restart; it trusts the changed module CA once it is restarted"
        warn "('papaia-ctl start')."
    fi
}

# After a switch back from `kritis` the bundled proxy starts with its folder of the platform
# PKI once more, because its stored hosts name files there (lib/module_tls.py,
# edge_hosts_left). Once npm-provision has rewritten them, a running proxy is recreated
# without the folder, so `standard` does not keep a client key mounted. Nothing happens under
# `kritis`, or while a host made by hand still names a file there. Never fatal: the next
# `start` leaves the folder out as well.
_edge_release_module_tls() {
    [ -f "$CONFIG_DIR/overrides/docker-compose.module-tls.override.yml" ] || return 0
    local released
    released="$(py_cli module-tls-release)" || return 0
    [ "${released%$'\r'}" = released ] || return 0
    _core_overrides quiet
    local -a core_args=(-f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}
        --env-file "$REPO_ROOT/src/.env")
    [ -n "$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running --quiet \
        nginx-proxy-manager 2>/dev/null)" ] || return 0
    info "Recreating the proxy without the certificates of the kritis profile"
    if ! docker compose ${core_args[@]+"${core_args[@]}"} up -d --no-deps --wait \
            nginx-proxy-manager; then
        warn "The proxy was not recreated without the certificates of the kritis profile; run"
        warn "'papaia-ctl start' again."
    fi
}

# ── post-restore before the first module ────────────────────────────────
# The step is `papaia-ctl post-restore` (backup.sh, lib/post_restore.py). A restore that
# wrote something leaves $CONFIG_DIR/post-restore.pending with the second it began, until
# the step succeeded. While it exists, `start` brings up Keycloak alone, runs
# the step and starts no module before it succeeded; `addon start` refuses. Whatever stops
# a restore half-way, the restored delegations do not come back usable with the next start.

# $1 = the time the restore began (empty: now). Returns the step's status.
_post_restore() {
    local -a flags=()
    [ -n "${1:-}" ] && flags+=(--since="$1")
    py_cli join-stack-network || true
    py_cli post-restore ${flags[@]+"${flags[@]}"}
}

# shellcheck disable=SC2034  # read by restore (backup.sh)
POST_RESTORE_STATUS=""  # ok | failed, set by _post_restore_before_modules

_post_restore_marker() {
    printf '%s/post-restore.pending' "$CONFIG_DIR"
}

# $1 = the second the restore began.
_post_restore_mark() {
    local marker
    marker="$(_post_restore_marker)"
    { printf '%s\n' "$1" > "$marker.tmp" && mv -f "$marker.tmp" "$marker"; } 2>/dev/null
}

_post_restore_clear() {
    rm -f "$(_post_restore_marker)"
}

# Fails when nothing is pending; prints the recorded second, or nothing when the marker
# cannot be read as one. The step then starts from now, which revokes more, never less.
_post_restore_pending() {
    local marker value=""
    marker="$(_post_restore_marker)"
    [ -f "$marker" ] || return 1
    value="$(head -c 32 "$marker" 2>/dev/null | tr -d '[:space:]')" || value=""
    [[ "$value" =~ ^[1-9][0-9]{0,9}$ ]] || value=""
    printf '%s' "$value"
}

# $1 = the second the restore began (may be empty).
_post_restore_hint() {
    local since_flag=""
    [ -n "${1:-}" ] && since_flag=" --since=$1"
    error "Sessions and delegations from the restore point may still be usable."
    error "'papaia-ctl start' runs the step before any module starts; with Keycloak"
    error "running, finish it with:"
    error "  papaia-ctl post-restore$since_flag --config-dir=$CONFIG_DIR"
}

# The pending step before the first module (BE-17): the images of the keycloak profile
# checked, Keycloak and its database started alone, the step run against them. Returns 0
# when nothing is pending or the step succeeded; otherwise non-zero, and the caller starts
# nothing else. $1 = 1 for --insecure-images.
# shellcheck disable=SC2034  # POST_RESTORE_STATUS is read by restore (backup.sh)
_post_restore_before_modules() {
    local insecure="${1:-0}" since
    # A restore that stopped on the way, or one with --no-restart (lib/sh/backup.sh).
    [ ! -f "$CONFIG_DIR/startgate-rewind.pending" ] || _startgate_rewind_pending 0 || return 3
    since="$(_post_restore_pending)" || return 0
    POST_RESTORE_STATUS="failed"
    info "A restore left post-restore pending; running it before any module starts..."
    # The core project as `start` describes it, so nothing that keeps running (a scoped
    # restore) is recreated. No add-on has started yet: an override that declares an add-on
    # network waits until that network exists, as in `start`.
    _core_compose_args 0
    local -a compose_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})
    # Without the keycloak profile (external_oidc) there is nothing to start: the step
    # reports that the delegations live at the external provider.
    # Captured first: under pipefail an early `grep -q` could fail the pipeline.
    local services=""
    services="$(docker compose ${compose_args[@]+"${compose_args[@]}"} \
        config --services 2>/dev/null)" || services=""
    if grep -qx keycloak <<< "$services"; then
        local list verified=0 up_rc=0
        list="$(mktemp)"
        ( _core_image_list "$list" keycloak ${compose_args[@]+"${compose_args[@]}"} \
            && _verify_images restore "$REPO_ROOT" "$list" 0 "$insecure" ) || verified=$?
        rm -f "$list"
        if [ "$verified" -eq 0 ]; then
            info "Starting Keycloak alone..."
            docker compose ${compose_args[@]+"${compose_args[@]}"} up -d --no-recreate keycloak || up_rc=$?
        fi
        if [ "$verified" -ne 0 ] || [ "$up_rc" -ne 0 ]; then
            error "Keycloak could not be started on its own; no module was started."
            [ -z "${_RESTORE_OPEN_ID:-}" ] && _post_restore_hint "$since"
            return 3
        fi
    fi
    if ! _post_restore "$since"; then
        error "post-restore failed; no module was started."
        [ -z "${_RESTORE_OPEN_ID:-}" ] && _post_restore_hint "$since"
        return 3
    fi
    _post_restore_clear
    POST_RESTORE_STATUS="ok"
}

# For commands that start a module without `start`: refuse while the step is pending.
_require_no_pending_post_restore() {
    local since
    since="$(_post_restore_pending)" || return 0
    error "A restore left post-restore pending; no module may start before it ran."
    _post_restore_hint "$since"
    exit 2
}

# ── the erasure journals of core modules (lib/core_journal.py) ──────────
# What the next `up` of the core must not create, as `--scale` flags and by name, and the
# modules `start` reports as not started. Set by _core_journal_before_up.
CORE_HOLD_FLAGS=()
CORE_HELD_SERVICES=""
CORE_HELD_MODULES=""
CORE_JOURNAL_REASON=""

# Before the core comes up: the volume of each module's own journal copy is handed to its
# user (the search server has none), and what a restore left due is applied to its
# database while the module is stopped. A module that cannot be brought level with its
# journal is held: `up` does not create its services, the step stays due and `start` fails
# at its end. Non-zero only when it cannot be told what is due: then nothing of the core
# may start.
# $1 = the profiles of this start ("" = the configured ones), $2... = the arguments `up`
# gets before its verb
_core_journal_before_up() {
    local profiles="$1"; shift
    CORE_HOLD_FLAGS=() CORE_HELD_SERVICES="" CORE_HELD_MODULES=""
    local plan=""
    if ! plan="$(py_cli core-journal-plan --profiles="$profiles" | tr -d '\r')"; then
        error "Whether the erasure journals of the core modules are applied cannot be told"
        error "(see above); the core was not started."
        return 3
    fi
    [ -n "$plan" ] || return 0
    local -a lines=() parts=() actions=()
    local line name="" backend="" frontend="" database="" init="" title="" hold="" trigger="" cid=""
    # Read into an array first: what runs for a module must not eat the lines after it. Not
    # with `mapfile`, which Bash 3.2 (macOS) does not have.
    while IFS= read -r line; do
        lines+=("$line")
    done <<< "$plan"
    for line in ${lines[@]+"${lines[@]}"}; do
        IFS=$'\t' read -r -a parts <<< "$line"
        case "${parts[0]:-}" in
            MODULE)
                name="${parts[1]}" backend="${parts[2]}" frontend="${parts[3]}"
                database="${parts[4]}" init="${parts[5]}" title="${parts[6]}"
                hold="" trigger="" cid="" actions=()
                ;;
            HOLD) hold="${parts[1]}" ;;
            TRIGGER) trigger="${parts[1]}" cid="${parts[2]}" ;;
            ACTION) actions+=("${parts[1]}") ;;
            END)
                if [ -z "$hold" ]; then
                    CORE_JOURNAL_REASON=""
                    _core_journal_apply "$name" "$backend" "$frontend" "$database" "$init" \
                        "$trigger" "$cid" "$#" "$@" ${actions[@]+"${actions[@]}"} \
                        || hold="$CORE_JOURNAL_REASON"
                fi
                if [ -n "$hold" ]; then
                    CORE_HOLD_FLAGS+=(--scale "$backend=0" --scale "$frontend=0")
                    CORE_HELD_SERVICES+=" $backend $frontend"
                    CORE_HELD_MODULES+=" $name"
                    error "The $title is not started: $hold"
                fi
                ;;
        esac
    done
    return 0
}

# One module of the plan: $1-$5 its name and services, $6/$7 trigger and correlation id of
# what is due, $8 the number of compose arguments that follow, then the due actions.
# Non-zero with the reason in CORE_JOURNAL_REASON.
_core_journal_apply() {
    local name="$1" backend="$2" frontend="$3" database="$4" init="$5" trigger="$6" cid="$7"
    local count="$8"; shift 8
    local -a compose_args=("${@:1:count}") actions=("${@:count+1}") piped=()
    if [ "${#actions[@]}" -gt 0 ]; then
        info "  $name: applying its erasure journal before it starts"
        if ! docker compose ${compose_args[@]+"${compose_args[@]}"} \
                stop "$frontend" "$backend" < /dev/null; then
            CORE_JOURNAL_REASON="it could not be stopped"
            return 1
        fi
    fi
    # "-": no service of the module writes or applies its journal, papaia-ctl does.
    if [ "$init" = "-" ]; then
        [ "${#actions[@]}" -gt 0 ] || return 0
        _knowledge_journal_apply "$name" "$backend" "$database" "$cid" \
            ${compose_args[@]+"${compose_args[@]}"}
        return
    fi
    if ! docker compose ${compose_args[@]+"${compose_args[@]}"} \
            run --rm -T --no-deps "$init" < /dev/null; then
        CORE_JOURNAL_REASON="the volume of its journal copy could not be prepared"
        return 1
    fi
    [ "${#actions[@]}" -gt 0 ] || return 0
    if ! docker compose ${compose_args[@]+"${compose_args[@]}"} \
            up -d --wait --no-deps --no-recreate "$database" < /dev/null; then
        CORE_JOURNAL_REASON="its database did not come up"
        return 1
    fi
    local action status output
    for action in ${actions[@]+"${actions[@]}"}; do
        output="$(mktemp)"
        # The output is kept as well: an `erasure-replay` reports its counts in it.
        if docker compose ${compose_args[@]+"${compose_args[@]}"} run --rm -T --no-deps \
                -e "PAPAIA_ERASURE_TRIGGER=$trigger" -e "PAPAIA_CORRELATION_ID=$cid" \
                "$backend" "$action" < /dev/null | tee "$output"; then
            piped=(${PIPESTATUS[@]+"${PIPESTATUS[@]}"})
        else
            piped=(${PIPESTATUS[@]+"${PIPESTATUS[@]}"})
        fi
        status="${piped[0]:-1}"
        _core_journal_record "$name" "$action" "$status" "$output" || return 1
    done
    return 0
}

# Records one run of a due action of a core module (the audit row and, on exit 0, the step
# done) and removes its output file. $1 name, $2 action, $3 exit status, $4 output file.
# Non-zero with the reason in CORE_JOURNAL_REASON.
_core_journal_record() {
    local name="$1" action="$2" status="$3" output="$4" recorded="" rc=0 kind text
    recorded="$(py_cli module-actions-done --name="$name" --action="$action" \
        --exit-code="$status" --output="$output")" || rc=$?
    rm -f "$output"
    if [ "$rc" -ne 0 ]; then
        CORE_JOURNAL_REASON="$action could not be recorded; it stays due"
        return 1
    fi
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            COUNT) info "  $name: ${text%$'\r'}" ;;
            WARN) warn "  ${text%$'\r'}" ;;
        esac
    done <<< "$recorded"
    if [ "$status" -ne 0 ]; then
        CORE_JOURNAL_REASON="$action failed (exit $status); it stays due"
        return 1
    fi
}

# The erasure journal of the search server, applied by papaia-ctl itself
# (lib/knowledge_journal.py): the server stays stopped, a one-off container of it reads and
# deletes in its database, and the host matches the journal in between. $1 name, $2
# service, $3 database, $4 correlation id, $5... the compose arguments. Non-zero with the
# reason in CORE_JOURNAL_REASON.
_knowledge_journal_apply() {
    local name="$1" backend="$2" database="$3" cid="$4"; shift 4
    local output status=0
    output="$(mktemp)"
    _knowledge_journal_steps "$backend" "$database" "$cid" "$@" > "$output" || status=$?
    _core_journal_record "$name" erasure-replay "$status" "$output"
}

# Prints the row `erasure_replayed`. What passes between the host and the container names
# persons: it stays in variables and pipes.
_knowledge_journal_steps() {
    local backend="$1" database="$2" cid="$3"; shift 3
    local request="" holders="" answer="" script=""
    request="$(py_cli knowledge-journal begin | tr -d '\r')" || return 3
    if [ -n "$request" ]; then
        script="$(py_cli knowledge-journal script | tr -d '\r')" || return 3
        docker compose "$@" up -d --wait --no-deps --no-recreate "$database" \
            < /dev/null >&2 || return 3
        holders="$(printf '%s' "$request" | docker compose "$@" run --rm -T --no-deps \
            --entrypoint python "$backend" -I -c "$script")" || return 3
        request="$(printf '%s' "$holders" | py_cli knowledge-journal match | tr -d '\r')" \
            || return 3
        answer="$(printf '%s' "$request" | docker compose "$@" run --rm -T --no-deps \
            --entrypoint python "$backend" -I -c "$script")" || return 3
        # No answer is not an empty journal.
        [ -n "$answer" ] || return 3
    fi
    printf '%s' "$answer" | py_cli knowledge-journal row --cid="$cid"
}

# A core module with a step due stays stopped until `start` ran it (after a restore without
# restart, and before the start that `recover-snapshot` runs). Non-zero when it may still
# run.
_core_journal_stop_due() {
    local services=""
    if ! services="$(py_cli core-journal-blocked-services | tr -d '\r')"; then
        warn "Which core modules have to be stopped cannot be told (see above)."
        return 1
    fi
    [ -n "$services" ] || return 0
    _core_compose_args 0
    # shellcheck disable=SC2086  # the service names are single words
    if ! docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} stop $services; then
        warn "Could not stop $services; stop them before anyone uses them again."
        return 1
    fi
}

# Takes out of the caller's `services` array the ones only `start` may create or recreate:
# a core module with a step due, or whose erasure journal cannot be used.
_core_journal_leave_blocked() {
    local blocked="" service
    local -a left=()
    if ! blocked="$(py_cli core-journal-blocked-services 2>/dev/null | tr -d '\r')"; then
        # Not knowing, the workplace and the search server are left to `start`.
        blocked="papaia-work-bff work-web qdrant-mcp qdrant-mcp-tls"
    fi
    [ -n "$blocked" ] || return 0
    for service in ${services[@]+"${services[@]}"}; do
        case " $blocked " in
            *" $service "*) info "$service stays as it is until 'papaia-ctl start'" ;;
            *) left+=("$service") ;;
        esac
    done
    services=(${left[@]+"${left[@]}"})
}

cmd_start() {
    local config_dir="$DEFAULT_CONFIG_DIR" addons="" profiles="" force=0 node="" unlock=0
    local insecure_images=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --insecure-images) insecure_images=1 ;;
            --addons) addons=1 ;;
            --no-addons) addons=0 ;;
            --profiles=*) profiles="${1#*=}" ;;
            --node=*) node="${1#*=}" ;;
            --unlock) unlock=1 ;;
            --force) force=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for start: $1"; exit 2 ;;
        esac
        shift
    done
    # Without a switch `start` brings up the core and every module chosen with setup or
    # installed since (BE-03: no switch to count); a partial start of core profiles
    # (--profiles) leaves the add-ons alone unless --addons asks for them.
    if [ -z "$addons" ]; then
        addons=1
        [ -n "$profiles" ] && addons=0
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    profiles="$(_complete_profiles "$profiles" "$CONFIG_DIR/.env" start)"
    # Left by a restore that was cut off before it merged the held add-on names.
    if [ -f "$CONFIG_DIR/state/names-restore/names-tombstones.json" ]; then
        py_cli names-restore-merge \
            || warn "Names held by uninstalled add-ons are not merged yet; see above."
    fi

    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        if [ "$unlock" -eq 1 ]; then
            # The operator's way out of an upgrade abandoned without a restore point: drop
            # the lock and let start put the checkout's release back on every node.
            warn "--unlock: releasing the upgrade lock; every node gets this checkout's release."
            py_cli cluster-lock --clear
            UPGRADE_IN_PROGRESS=1
        fi
        _start_distributed "$node" "$profiles" "$addons" "$force" "$insecure_images"
        return
    fi
    _require_no_node "$node"
    if [ "$unlock" -eq 1 ]; then
        error "--unlock is for a distributed installation; this one runs on one host."
        exit 2
    fi

    # Compatibility gate for the upgrade case: the core may have moved since
    # the addons were installed. Refuse before anything is materialised or
    # started; --force degrades incompatibilities to warnings.
    local -a check_flags=()
    [ "$force" -eq 1 ] && check_flags+=(--force)
    if ! py_cli addon-check ${check_flags[@]+"${check_flags[@]}"}; then
        error "Addon compatibility check failed. See 'papaia-ctl addon check', or re-run with --force to override."
        exit 2
    fi

    # Before materialising, so variables a newer checkout ships reach the
    # checkout copy in the same start. Silent unless something was added.
    py_cli sync-env

    info "Materialising configuration into checkout..."
    py_cli materialize-core

    info "Rendering current configuration..."
    # The exit is explicit: the upgrade calls `start` where errexit is off, and a refused
    # render (an unknown model in WORK_EXTRA_MODELS) must not go on to start anything.
    py_cli render --push-follows || exit $?

    # With PAPAIA_SUBNET_POOL: no network of another stack in the pool and none of this
    # installation outside it, before the first container (docs/network.md).
    if ! py_cli subnet-pool-check; then
        error "The networks do not fit PAPAIA_SUBNET_POOL; nothing was started."
        exit 2
    fi

    # The certificates of the platform PKI, before anything starts: a service that needs
    # them must find them (docs/pki.md). Under the kritis profile this also refuses an
    # active add-on without a `pki:` request.
    if ! py_cli pki-issue; then
        error "The platform PKI could not issue the certificates; nothing was started."
        exit 2
    fi

    # The registry reads its token file for the key service when it starts and stops without
    # one: a placeholder until `connect-keys bootstrap` (lib/connect_keys.py). No-op without
    # the profile `connect-keyservice`.
    py_cli connect-keys-prepare || true

    # The audit store (profile `audit`, always on) needs its certificates and passwords
    # before `up`; existing ones are kept.
    py_cli audit-prepare
    # Without --profiles, `up` below takes an exported COMPOSE_PROFILES over the env file,
    # as Compose does; the certificates follow the same profiles.
    _audit_source_certs "${profiles:-${COMPOSE_PROFILES:-}}"
    _require_readable_service_files "${profiles:-${COMPOSE_PROFILES:-}}"

    # The native LocalAI of an Apple Silicon Mac (LOCALAI_RUNTIME=native): its binary and
    # start script, before `up` so a failed download is reported before the stack moves.
    LOCALAI_NATIVE="off"
    if _profiles_include_localai "$profiles"; then
        _localai_native_install
    fi

    local env_file="$REPO_ROOT/src/.env"

    # Before the addons, so an unresolvable profile set aborts the whole command
    # instead of leaving the addons started and the core down. Checked against
    # the core compose file only; a broken override still fails `up` loudly.
    if [ -n "$profiles" ]; then
        _require_profiles_resolve "$profiles" "$env_file" -f "$COMPOSE_FILE"
    fi

    # The add-ons' env files and overrides as `up` will use them, before the image check:
    # an add-on compose file picks its image through variables of the bundle .env that
    # addon-start copies over the checkout's, and the re-render may change the overrides.
    # --no-keycloak: Keycloak may not be up yet; the keycloak-role-sync step below
    # creates the add-on clients. Nothing is started here. An add-on that cannot be
    # prepared is left out of this start; the core and the other add-ons still start, and
    # `start` names it and fails at its end.
    local addon_name addon_path
    local -a active_addons=() ready_addons=() failed_addons=()
    if [ "$addons" -eq 1 ]; then
        while IFS= read -r addon_name; do
            [ -n "$addon_name" ] && active_addons+=("$addon_name")
        done < <(py_cli active-addons 2>/dev/null)
        for addon_name in ${active_addons[@]+"${active_addons[@]}"}; do
            info "  addon $addon_name: materialising env"
            if py_cli addon-start --name="$addon_name" --no-keycloak ${check_flags[@]+"${check_flags[@]}"}; then
                ready_addons+=("$addon_name")
            else
                error "Add-on $addon_name could not be prepared; it is left out of this start."
                failed_addons+=("$addon_name")
            fi
        done
    fi

    # Overrides that declare add-on networks as external are skipped while such a
    # network does not exist (see _core_override_files); built once, before the
    # check, so the images checked are the images `up` starts.
    _core_compose_args "$addons"
    local -a compose_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})

    # Before the first container of the core or an add-on: every image this command
    # starts, core and active add-ons (each with its own list), in one check (digest
    # and signature). A refusal is returned, not an exit, so a caller such as the
    # second phase of an upgrade still reports it.
    local image_list
    image_list="$(mktemp)"
    _core_image_list "$image_list" "$profiles" ${compose_args[@]+"${compose_args[@]}"}
    # A one-shot service of an erasure journal is in no profile `config --images` lists.
    if ! py_cli core-journal-images >> "$image_list"; then
        error "Could not list the images to check. Nothing was started."
        rm -f "$image_list"
        return 2
    fi
    ADDON_IMAGE_FLAGS=() ADDON_IMAGE_FILES=()
    [ "$addons" -eq 1 ] && _addon_image_flags
    local verified=0
    ( _verify_images start "$REPO_ROOT" "$image_list" 0 "$insecure_images" \
        ${ADDON_IMAGE_FLAGS[@]+"${ADDON_IMAGE_FLAGS[@]}"} ) || verified=$?
    rm -f "$image_list"
    _addon_image_files_remove
    [ "$verified" -eq 0 ] || return 2

    # A restore left post-restore pending (see above): Keycloak alone, then the step, and
    # no add-on or core module before it succeeded (BE-17).
    _post_restore_before_modules "$insecure_images" || return 3

    # Before the core: an add-on's network has to exist before the core's overrides can
    # attach to it. One that fails is recorded and the next one starts.
    local -a started_addons=()
    if [ "$addons" -eq 1 ]; then
        info "Starting active addons..."
        for addon_name in ${ready_addons[@]+"${ready_addons[@]}"}; do
            info "  addon $addon_name: starting"
            if addon_path="$(_addon_path "$addon_name")" \
                    && _addon_compose_up "$addon_name" "$addon_path"; then
                started_addons+=("$addon_name")
                continue
            fi
            error "Add-on $addon_name did not start; the core starts without it."
            failed_addons+=("$addon_name")
        done
        _addon_join_late_networks ${started_addons[@]+"${started_addons[@]}"}
    fi
    # The list above counted the network of every active add-on as present. One that could
    # not be prepared or did not start has created none, and an override joining it would
    # fail `up` of the whole core: the overrides are chosen again from the networks that
    # exist now, and the ones left out are named. The images checked above cover them all.
    if [ "${#failed_addons[@]}" -gt 0 ]; then
        _core_compose_args 0
        compose_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})
    fi

    # A core module with an erasure journal comes up level with it, or not at all.
    _core_journal_before_up "${profiles:-${COMPOSE_PROFILES:-}}" \
        ${compose_args[@]+"${compose_args[@]}"} || return 3

    local up_flags=(-d)
    if _stopped_containers_go_stale; then
        up_flags+=(--force-recreate)
    fi
    if _pull_quietly; then
        up_flags+=(--quiet-pull)
        info "Starting the containers; missing images are pulled without progress output..."
    fi
    up_flags+=(${CORE_HOLD_FLAGS[@]+"${CORE_HOLD_FLAGS[@]}"})

    # A whole start (no --profiles) runs exactly the profiles that are on: what a profile
    # switched off since the last start left running goes now, its data stays.
    if [ -z "$profiles" ]; then
        _remove_inactive_core_services ${compose_args[@]+"${compose_args[@]}"}
    fi

    if [ -n "$profiles" ]; then
        info "Starting core with profiles: $profiles"
        COMPOSE_PROFILES="$profiles" docker compose ${compose_args[@]+"${compose_args[@]}"} up ${up_flags[@]+"${up_flags[@]}"}
    else
        docker compose ${compose_args[@]+"${compose_args[@]}"} up ${up_flags[@]+"${up_flags[@]}"}
    fi
    # For the move of `upgrade` (upgrade.sh): a step that fails from here on leaves them up.
    [ -z "${PAPAIA_STARTED_MARKER:-}" ] || : > "$PAPAIA_STARTED_MARKER"

    # After `up`, so LiteLLM is there when LocalAI answers. The init job need not have
    # finished: LocalAI reads a model's `<name>.yaml` on the first request for it.
    _localai_native_start

    # `up` leaves a running me-web as it is; the module CAs `pki-issue` copied above reach
    # it with a restart.
    _me_web_reload_module_ca

    # In a container (papaia-manager and its runners) the provisioning steps reach the stack
    # over its network, which `up` has just created; on the host this does nothing.
    py_cli join-stack-network || true

    # The steps after `up` (docs/adr/0033). One that creates clients, roles or rights fails
    # `start` when it fails: the stack stays up, every later step still runs, and the
    # command ends non-zero with the cause and the retry command instead of the success
    # line. The proxy hosts of npm-provision grant nothing; a failure there stays a warning.
    local -a failed_steps=()
    local -a npm_flags=()
    # A partial start that does not name nginx touches the proxy only when this
    # installation's own proxy manager runs.
    [ -n "$profiles" ] && npm_flags+=(--profiles="$profiles")
    if ! py_cli npm-provision ${npm_flags[@]+"${npm_flags[@]}"}; then
        warn "NPM proxy-host provisioning failed. Once the stack is healthy, run 'papaia-ctl npm-provision' to retry."
    fi

    # The realm's clients, roles and rights; on the host without a published Keycloak
    # port it runs in the one-shot container whose image the check above covered.
    if ! py_cli keycloak-role-sync; then
        failed_steps+=("Keycloak role sync failed: the realm may lack the clients, roles and rights of the core and the modules. Once Keycloak is healthy, run 'papaia-ctl keycloak-role-sync' to retry.")
    fi

    # The realm's signing keys for papaia-audit's read API (service/token-keys.json), with
    # the audit profile and the bundled Keycloak; without them the read API answers 503.
    if ! py_cli audit-token-keys --when-audit; then
        failed_steps+=("The realm's signing keys for papaia-audit (service/token-keys.json) could not be written: its read API refuses every token, so person requests cannot be confirmed. Once Keycloak is healthy, run 'papaia-ctl audit token-keys' to retry.")
    fi

    # The realm's signing keys for the sign-in of agentgateway's administration UI, with
    # the profile agentgateway; without them the UI stays off.
    if ! py_cli agentgateway-ui-keys; then
        failed_steps+=("The realm's signing keys for agentgateway could not be written: its administration UI may be off or refuse the sign-in. Once Keycloak is healthy, run 'papaia-ctl start' again.")
    fi

    # The database role papaia-replay reads the chat with.
    if ! py_cli replay-chat-sync; then
        failed_steps+=("The chat role of papaia-replay could not be set up. Once the chat database is healthy, run 'papaia-ctl start' again.")
    fi

    # The model keys of the modules, and the deletion of the revoked ones. Its outcome is
    # in the two variables below, not in errexit: it runs on the left of `||`.
    _model_keys_sync "$addons" || true
    # An add-on started again just now may offer a network that was missing before.
    if [ -n "$MODEL_KEYS_RESTARTED" ]; then
        # shellcheck disable=SC2086  # the add-on names are single words
        _addon_join_late_networks ${started_addons[@]+"${started_addons[@]}"} $MODEL_KEYS_RESTARTED
    fi
    if [ "$MODEL_KEYS_UNCHECKED" -ne 0 ]; then
        failed_steps+=("Not every module key could be checked; a revoked key may still be valid. Once the model gateway is healthy and the add-on manifests are fixed, run 'papaia-ctl start --addons' again.")
    fi
    if [ -n "$MODEL_KEYS_NOT_RESTARTED" ]; then
        failed_steps+=("Add-on(s) with a new model key not started again, still running with the old key:${MODEL_KEYS_NOT_RESTARTED}. Fix the cause above, then run 'papaia-ctl start --addons' again.")
    fi
    # An add-on that did not start before `up` because it had no model key yet (LiteLLM was
    # not up, cli_addon._ensure_model_key) has just been started again with its key: it is
    # no longer named as not started. When the overrides joining its networks were left
    # out of the core's `up` because those networks did not exist then, they are chosen
    # again and the core is brought up once more, which attaches the services they name.
    if [ "${#failed_addons[@]}" -gt 0 ] && [ -n "$MODEL_KEYS_RESTARTED" ]; then
        local -a still_failed=()
        for addon_name in ${failed_addons[@]+"${failed_addons[@]}"}; do
            case " $MODEL_KEYS_RESTARTED " in
                *" $addon_name "*) info "  addon $addon_name: running with its model key" ;;
                *) still_failed+=("$addon_name") ;;
            esac
        done
        if [ "${#still_failed[@]}" -lt "${#failed_addons[@]}" ]; then
            failed_addons=(${still_failed[@]+"${still_failed[@]}"})
            local chosen="${compose_args[*]}" again=0
            _core_compose_args 0
            compose_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})
            if [ "${compose_args[*]}" != "$chosen" ]; then
                info "Attaching the core to the networks of the add-ons started again..."
                if [ -n "$profiles" ]; then
                    COMPOSE_PROFILES="$profiles" docker compose ${compose_args[@]+"${compose_args[@]}"} up -d \
                        ${CORE_HOLD_FLAGS[@]+"${CORE_HOLD_FLAGS[@]}"} || again=$?
                else
                    docker compose ${compose_args[@]+"${compose_args[@]}"} up -d \
                        ${CORE_HOLD_FLAGS[@]+"${CORE_HOLD_FLAGS[@]}"} || again=$?
                fi
                if [ "$again" -ne 0 ]; then
                    failed_steps+=("The core could not be attached to the networks of the add-ons started again with their model key. Once the cause above is fixed, run 'papaia-ctl start' again.")
                fi
            fi
        fi
    fi
    if [ -n "$CORE_HELD_MODULES" ]; then
        failed_steps+=("Core module(s) not started, not level with their erasure journal:${CORE_HELD_MODULES} (see above). Fix the cause, then run 'papaia-ctl start' again.")
    fi
    # An add-on that did not start is the one failure that leaves the core as `start` meant
    # it: the exit status says so (4, below) as long as no other step failed.
    local addons_not_started=""
    if [ "${#failed_addons[@]}" -gt 0 ]; then
        addons_not_started="${failed_addons[*]}"
        failed_steps+=("Add-on(s) not started: ${addons_not_started}. The core and the other add-ons run; fix the cause above, then run 'papaia-ctl addon start <name>' for each (or upgrade the add-on to a version that starts).")
    fi

    _edge_release_module_tls

    # papaia-ctl's own audit rows (this start's included) to papaia-audit, once it answers
    # (lib/audit_delivery.py). Rows that do not go now wait; `doctor audit_outbox` warns.
    py_cli audit-deliver --wait=60 --quiet || true

    # A key service of the registry starts sealed after every restart. That is no failure of
    # the start: the registry runs, and one line says what to do (docs/connect-keys.md).
    py_cli connect-keys-notice || true

    if [ "${#failed_steps[@]}" -gt 0 ]; then
        local step_error
        for step_error in ${failed_steps[@]+"${failed_steps[@]}"}; do
            error "$step_error"
        done
        # Exit status 4: the core runs and only add-ons did not start. `upgrade` goes on
        # with a warning (docs/troubleshooting.md); every other failed step is 3.
        if [ -n "$addons_not_started" ] && [ "${#failed_steps[@]}" -eq 1 ]; then
            error "start ended without the add-on(s) above: the core runs."
            return 4
        fi
        error "start did not complete: the containers run, but the step(s) above failed."
        return 3
    fi
    success "start complete."
}

# Remove the containers of the core services whose profiles are all off. `up` acts on the
# services of the profiles that are on and leaves the others alone: they are not orphans,
# the service is still declared. So after `setup --no-librechat` the chat would go on
# running as before. `rm --stop --force` removes the containers and keeps every volume (the
# data comes back with the profile). Add-ons are projects of their own and are not touched.
# The arguments are the Compose arguments of `up` (CORE_COMPOSE_ARGS). Every profile the
# files declare is passed as COMPOSE_PROFILES, so a service is found and named by Compose
# whatever its profile; `COMPOSE_PROFILES=*` is not relied on (see _uninstall_clean_up_core).
# A failure only warns: the stack still starts, and the next start tries again.
_remove_inactive_core_services() {
    local declared active running service
    local -a gone=()
    if ! declared="$(docker compose "$@" config --profiles 2>/dev/null)"; then
        warn "Could not list the profiles of the core; containers of a profile switched off were not looked for."
        return 0
    fi
    declared="$(printf '%s\n' "$declared" | tr -d '\r' | sed '/^$/d' | paste -sd, -)"
    [ -n "$declared" ] || return 0
    if ! active="$(docker compose "$@" config --services 2>/dev/null)" \
            || ! running="$(COMPOSE_PROFILES="$declared" docker compose "$@" ps --all --format '{{.Service}}' 2>/dev/null)"; then
        warn "Could not list the containers of the core; those of a profile switched off were not looked for."
        return 0
    fi
    active="$(printf '%s\n' "$active" | tr -d '\r')"
    while IFS= read -r service; do
        service="${service%$'\r'}"
        [ -n "$service" ] || continue
        case $'\n'"$active"$'\n' in *$'\n'"$service"$'\n'*) continue ;; esac
        case " ${gone[*]+${gone[*]}} " in *" $service "*) continue ;; esac
        gone+=("$service")
    done <<< "$running"
    [ "${#gone[@]}" -gt 0 ] || return 0
    info "Removing the containers of profiles that are off: ${gone[*]} (their volumes are kept)"
    if ! COMPOSE_PROFILES="$declared" docker compose "$@" rm --stop --force ${gone[@]+"${gone[@]}"}; then
        warn "Could not remove: ${gone[*]}. They are still running; 'papaia-ctl stop --clean-up --profiles=<profile>' removes them."
        return 0
    fi
    success "Removed the containers of switched-off profiles: ${gone[*]}"
}

# The outcome of _model_keys_sync: 1 when not every key could be checked, the add-ons
# with a new key that were not started again, and the ones that were (each name after a
# space).
MODEL_KEYS_UNCHECKED=0
MODEL_KEYS_NOT_RESTARTED=""
MODEL_KEYS_RESTARTED=""

# After `up`: every module that declares model needs holds its own LiteLLM key, and keys
# revoked while LiteLLM was down are deleted (docs/model-gateway.md). An add-on whose key
# changed is materialised and started again, so its containers see the key. The add-ons
# whose key did change are started again even when another key could not be checked, and
# one that fails does not stop the next. Every failure is checked explicitly and recorded
# in the two variables above, since a caller may run this where errexit is off; then the
# function returns 1 and `start` fails at its end (docs/adr/0033).
# $1 = 1 when the add-ons are part of this start
_model_keys_sync() {
    local addons="$1" out="" changed="" core_changed="" line addon_name addon_path
    MODEL_KEYS_UNCHECKED=0
    MODEL_KEYS_NOT_RESTARTED=""
    MODEL_KEYS_RESTARTED=""
    out="$(py_cli model-keys-sync)" || MODEL_KEYS_UNCHECKED=1
    while IFS= read -r line; do
        case "$line" in
            MODEL_KEY_CHANGED=*) changed+="${line#MODEL_KEY_CHANGED=}"$'\n' ;;
            MODEL_KEY_CHANGED_CORE=*) core_changed+=" ${line#MODEL_KEY_CHANGED_CORE=}" ;;
        esac
    done <<< "$out"
    # A core module (the workplace, the search server, the ingester): its services are
    # recreated so they read the new key. The sync writes the key into the configuration
    # bundle, and Compose reads the checkout copy the start materialised before `up`: copy
    # the bundle again first, or the services come back with the old key (the master key
    # of an installation up to 1.14, none on a first start).
    # A held module (see _core_journal_before_up) is not created here either; the next
    # start creates it with the key.
    if [ -n "$CORE_HELD_SERVICES" ]; then
        local service changed_now=""
        for service in $core_changed; do
            case " $CORE_HELD_SERVICES " in
                *" $service "*) ;;
                *) changed_now+=" $service" ;;
            esac
        done
        core_changed="$changed_now"
    fi
    # Nor one that only `start` with its profile may create (a step is due).
    if [ -n "$core_changed" ]; then
        local -a services=()
        read -ra services <<< "$core_changed"
        _core_journal_leave_blocked
        core_changed=""
        [ "${#services[@]}" -eq 0 ] || core_changed=" ${services[*]}"
    fi
    if [ -n "$core_changed" ]; then
        info "  new model key for core service(s):${core_changed}; starting them again"
        _core_compose_args "$addons"
        # shellcheck disable=SC2086  # the service names are single words
        if ! py_cli materialize-core \
            || ! docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} \
                up -d --no-deps --force-recreate $core_changed; then
            error "Core service(s)${core_changed} not started again with the new model key."
            MODEL_KEYS_NOT_RESTARTED+="${core_changed}"
        fi
    fi
    if [ -n "$changed" ] && [ "$addons" -ne 1 ]; then
        warn "New model keys for: $(printf '%s' "$changed" | tr '\n' ' ')- run"
        warn "'papaia-ctl start --addons' so these add-ons see them."
    elif [ -n "$changed" ]; then
        while IFS= read -r addon_name; do
            [ -n "$addon_name" ] || continue
            info "  addon $addon_name: new model key, starting it again"
            if py_cli addon-start --name="$addon_name" --no-keycloak \
                    && addon_path="$(_addon_path "$addon_name")" \
                    && _addon_compose_up "$addon_name" "$addon_path"; then
                MODEL_KEYS_RESTARTED+=" $addon_name"
                continue
            fi
            error "Add-on $addon_name was not started again with its new model key."
            MODEL_KEYS_NOT_RESTARTED+=" $addon_name"
        done <<< "$changed"
    fi
    [ "$MODEL_KEYS_UNCHECKED" -eq 0 ] && [ -z "$MODEL_KEYS_NOT_RESTARTED" ]
}

# addon_api 17: an add-on that came up before the one whose offered network it joins runs
# without that network (the join is left out while the network is missing), and two add-ons
# that dock onto each other have no order that avoids it. Once the add-ons of a command are
# up, the running services that lack one are recreated, and only they (`--no-deps`):
# nothing stopped is started and no core service is touched. A failure only warns; the
# add-on runs as before. One host only: a network does not span nodes.
# $@ = the add-ons the command started
_addon_join_late_networks() {
    [ "$#" -gt 0 ] || return 0
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    local addon_name addon_path service
    local -a services
    for addon_name in "$@"; do
        services=()
        while IFS= read -r service; do
            service="${service%$'\r'}"
            # A service name, never an option of `docker compose up`.
            case "$service" in ""|-*|*[!a-zA-Z0-9_.-]*) continue ;; esac
            services+=("$service")
        done < <(py_cli addon-late-joins --name="$addon_name")
        [ "${#services[@]}" -gt 0 ] || continue
        info "  addon $addon_name: joining the networks offered since it started: ${services[*]}"
        if addon_path="$(_addon_path "$addon_name")" \
                && _addon_compose up "$addon_name" "$addon_path" -d --no-deps \
                    ${services[@]+"${services[@]}"}; then
            continue
        fi
        warn "Add-on $addon_name stays off a network another add-on offers; run 'papaia-ctl addon start $addon_name'."
    done
    return 0
}

# What the native LocalAI step of `start` did (LOCALAI_NATIVE = off | skipped | installed |
# unchanged | failed), the pinned version, and whether a running job has to be
# restarted (a new binary, start script or key). Set by _localai_native_install.
LOCALAI_NATIVE="off"
LOCALAI_NATIVE_VERSION=""
LOCALAI_NATIVE_REPLACED=""
LOCALAI_NATIVE_RESTART="0"

# Whether a --profiles list covers LocalAI; no list means the whole stack.
_profiles_include_localai() {
    [ -z "$1" ] && return 0
    case ",$1," in
        *,localai,*) return 0 ;;
    esac
    return 1
}

# Installs the pinned LocalAI binary and writes the start script. Inside a container
# (papaia-manager) or on a host other than an Apple Silicon Mac with Docker Desktop it
# warns and skips; a failed download or checksum warns and the rest of the stack starts.
_localai_native_install() {
    local line out rc=0
    LOCALAI_NATIVE="off"
    LOCALAI_NATIVE_RESTART="0"
    out="$(py_cli localai-native-install)" || rc=$?
    if [ "$rc" -ne 0 ]; then
        LOCALAI_NATIVE="failed"
        warn "The native LocalAI was not installed (see above). Fix the cause and run 'papaia-ctl start' again."
        return 0
    fi
    while IFS= read -r line; do
        line="${line%$'\r'}"
        case "$line" in
            LOCALAI_NATIVE=*) LOCALAI_NATIVE="${line#*=}" ;;
            LOCALAI_NATIVE_VERSION=*) LOCALAI_NATIVE_VERSION="${line#*=}" ;;
            LOCALAI_NATIVE_REPLACED=*) LOCALAI_NATIVE_REPLACED="${line#*=}" ;;
            LOCALAI_NATIVE_RESTART=*) LOCALAI_NATIVE_RESTART="${line#*=}" ;;
        esac
    done <<< "$out"
}

# After `up`: load the launchd job (or restart it for a new binary) and wait for /readyz.
# Nothing when the install step was off, skipped or failed; a launchctl error warns and
# the rest of `start` goes on.
_localai_native_start() {
    case "$LOCALAI_NATIVE" in
        installed|unchanged) : ;;
        *) return 0 ;;
    esac
    if [ -n "$LOCALAI_NATIVE_REPLACED" ]; then
        info "LocalAI $LOCALAI_NATIVE_VERSION replaces $LOCALAI_NATIVE_REPLACED."
    fi
    local -a flags=()
    [ "$LOCALAI_NATIVE_RESTART" = "1" ] && flags+=(--restart)
    if ! py_cli localai-native-start ${flags[@]+"${flags[@]}"}; then
        warn "The native LocalAI did not start (see above). Fix the cause and run 'papaia-ctl start' again."
    fi
    return 0
}

# Before the Compose part of `stop`: unload and disable the launchd job, so LocalAI stays
# off after a login. $1 = profile list, $2 = 1 to delete the models and backends as well.
# Python decides whether there is a job; off a Mac and in a container it warns and skips.
_localai_native_stop() {
    local profiles="$1" purge="$2"
    _profiles_include_localai "$profiles" || return 0
    local -a flags=()
    [ "$purge" -eq 1 ] && flags+=(--purge-models)
    if ! py_cli localai-native-stop ${flags[@]+"${flags[@]}"}; then
        warn "The native LocalAI was not stopped (see above). Check it with 'papaia-ctl doctor'."
    fi
    return 0
}

# The two provisioning steps `start` runs after `docker compose up`, as commands of their
# own so an operator can retry one when `start` reports it failed. `start` calls py_cli
# directly with the CONFIG_DIR it parsed; standalone, the command has to parse
# --config-dir itself like every other command, or py_cli expands an unset CONFIG_DIR.
cmd_npm_provision() { _provisioning_step npm-provision "$@"; }

# The realm sync as a command also brings the core services onto the networks of the
# add-ons their confirmed pairings reach (_core_rejoin_addon_networks, addon.sh) and
# restarts a me-web that started before a module CA changed (_me_web_reload_module_ca),
# whether the sync succeeded or not; its status stays the command's.
cmd_keycloak_role_sync() {
    local rc=0
    _provisioning_step keycloak-role-sync "$@" || rc=$?
    _core_rejoin_addon_networks
    _me_web_reload_module_ca
    return "$rc"
}

# papaia-ctl proxy list [--json]: host name -> internal target of every web interface of
# the core and the active add-ons (lib/ingress.py), the forwards an external proxy needs.
cmd_proxy() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" json=0
    shift || true
    case "$sub" in
        list) ;;
        *) error "Unknown 'proxy' subcommand: '${sub:-<none>}'. Valid: list."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for proxy list: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local -a flags=()
    [ "$json" -eq 1 ] && flags+=(--json)
    py_cli proxy-list ${flags[@]+"${flags[@]}"}
}

# `realm sync` also runs at the end of every keycloak-role-sync step; on its own it takes
# --check, which compares the realm with the declarations and changes nothing.
cmd_realm_sync() {
    local config_dir="$DEFAULT_CONFIG_DIR" check=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --check) check=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for realm sync: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "In a distributed installation the realm sync runs on Keycloak's node: run 'papaia-ctl keycloak-role-sync'."
        exit 2
    fi
    py_cli join-stack-network || true
    local -a flags=()
    [ "$check" -eq 1 ] && flags+=(--check)
    local rc=0
    py_cli realm-sync ${flags[@]+"${flags[@]}"} || rc=$?
    if [ "$check" -eq 0 ]; then
        _core_rejoin_addon_networks
        _me_web_reload_module_ca
    fi
    return "$rc"
}

# papaia-ctl realm keys apply <module>: register the public keys the module wrote to the
# files it declares in client_keys[], without a full realm sync (a key rotation).
cmd_realm_keys() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" module=""
    shift || true
    if [ "$sub" != "apply" ]; then
        error "Unknown 'realm keys' subcommand: '${sub:-<none>}'. Valid: apply."; exit 2
    fi
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for realm keys apply: $1"; exit 2 ;;
            *)
                if [ -z "$module" ]; then
                    module="$1"
                else
                    error "Unknown argument for realm keys apply: $1"; exit 2
                fi ;;
        esac
        shift
    done
    if [ -z "$module" ]; then
        error "realm keys apply needs a module: papaia-ctl realm keys apply <module>"; exit 2
    fi
    if ! [[ "$module" =~ ^[a-z][a-z0-9-]{0,63}$ ]]; then
        error "'$module' is not a module name"; exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "In a distributed installation the realm sync runs on Keycloak's node: run 'papaia-ctl keycloak-role-sync'."
        exit 2
    fi
    py_cli join-stack-network || true
    py_cli realm-keys-apply --module "$module"
}

# papaia-ctl catalog render: platform/services.json from the exposes declarations of the
# installed add-ons and the active core profiles, and platform/presets.json from the
# workplace presets. setup, start and every addon command render them as well; this renders
# them alone, without touching anything else.
cmd_catalog_render() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for catalog render: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli catalog-render --require-presets
}

cmd_model_migrate_report() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --write|--declare-servers) flags+=("$1") ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for model-gateway migrate-report: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli model-migrate-report ${flags[@]+"${flags[@]}"}
}

# papaia-ctl rag egress: the RAG ingester's allow list at papaia-egress follows its job
# catalog again (after a source was added or changed in papaia-manager); nothing restarts.
cmd_rag_egress() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for rag egress: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli rag-egress
}

# papaia-ctl catalog ceiling list|request|approve|revoke: the operator's ceilings for the
# data class of a catalog entry (lib/class_ceiling.py). A ceiling only lowers a declared
# class; another host account than the one that requested it confirms it, and the next
# catalog render applies it.
cmd_catalog_ceiling() {
    local action="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" json=0
    local -a args=()
    shift || true
    case "$action" in
        list|request|approve|revoke) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'catalog ceiling' subcommand: '${action:-<none>}'. Valid: list, request, approve, revoke."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            --entry=*|--operation=*) args+=("$1") ;;
            --class=*|--justification=*)
                if [ "$action" != "request" ]; then
                    error "${1%%=*} is an option of 'catalog ceiling request' only."; exit 2
                fi
                args+=("$1")
                ;;
            -y|--yes)
                error "catalog ceiling $action takes no -y: a ceiling is decided explicitly."
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for catalog ceiling $action: $1"; exit 2 ;;
        esac
        shift
    done
    if [ "$json" -eq 1 ] && [ "$action" != "list" ]; then
        error "--json is an option of 'catalog ceiling list' only."; exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ "$action" = "list" ]; then
        if [ "$json" -eq 1 ]; then
            py_cli catalog-ceiling-list --json
        else
            py_cli catalog-ceiling-list
        fi
        return
    fi
    py_cli "catalog-ceiling-$action" ${args[@]+"${args[@]}"}
}

# papaia-ctl privacy-pack: the data protection package. Without --installation it writes
# (or with --check compares) docs/de/datenschutz/ of this checkout and needs no setup;
# with --installation it writes the package of the installation in --config-dir.
cmd_privacy_pack() {
    local config_dir="$DEFAULT_CONFIG_DIR" installation=0
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            --installation) installation=1; flags+=("$1") ;;
            --check|--lang=*|--out=*|--format=*|--backup-retention=*|--offsite=*|--offsite-retention=*)
                flags+=("$1") ;;
            *) error "Unknown option for privacy-pack: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    [ "$installation" -eq 1 ] && _require_setup_done
    py_cli privacy-pack ${flags[@]+"${flags[@]}"}
}

# papaia-ctl person find|export|erase|status|run|handover|sweep: information and erasure
# for a person whose account is gone (lib/person_request.py, lib/person.py). export and
# erase only file a request; it runs (`person run`) once a second person confirmed it in
# the manager. Every module call is one audit row.
cmd_person() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR"
    shift || true
    case "$sub" in
        find|export|erase|status|run|handover|sweep) ;;
        verify-erasures) _person_verify_cli "$@"; return ;;
        *)
            error "Unknown 'person' subcommand: '${sub:-<none>}'. Valid: find, export, erase, status, run, handover, sweep, verify-erasures."
            exit 2 ;;
    esac
    local -a flags=() ids=()
    local now=0 requested=0 confirmed=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            --name=*|--email=*)
                [ "$sub" = "find" ] || { error "Unknown option for person $sub: $1"; exit 2; }
                flags+=("$1") ;;
            --sub=*)
                case "$sub" in export|erase) ;; *) error "Unknown option for person $sub: $1"; exit 2 ;; esac
                flags+=("$1") ;;
            --requested-by=*|--confirmed-by=*)
                case "$sub" in export|erase) ;; *) error "Unknown option for person $sub: $1"; exit 2 ;; esac
                case "$1" in --requested-by=*) requested=1 ;; *) confirmed=1 ;; esac
                flags+=("$1") ;;
            --transfer-to=*)
                [ "$sub" = "erase" ] || { error "Unknown option for person $sub: $1"; exit 2; }
                flags+=("$1") ;;
            --now)
                [ "$sub" = "erase" ] || { error "Unknown option for person $sub: $1"; exit 2; }
                now=1 ;;
            -*) error "Unknown option for person $sub: $1"; exit 2 ;;
            *)
                case "$sub" in status|run|handover) ids+=("$1") ;;
                    *) error "Unknown argument for person $sub: $1"; exit 2 ;; esac ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$sub" in
        find) py_cli person-find ${flags[@]+"${flags[@]}"} ;;
        sweep) py_cli person-sweep ;;
        export|erase)
            if [ "$requested" -eq 0 ] || [ "$confirmed" -eq 0 ]; then
                error "person $sub needs --requested-by=SUB and --confirmed-by=SUB: a second person confirms the request in the manager."
                exit 2
            fi
            if [ "$sub" = "erase" ] && [ "$now" -eq 0 ]; then
                error "person erase deletes the person's data in every module; pass --now."
                exit 2
            fi
            py_cli person-request --operation="$sub" ${flags[@]+"${flags[@]}"} ;;
        status|run|handover)
            if [ "${#ids[@]}" -ne 1 ]; then
                error "person $sub needs the request id that person export|erase printed."
                exit 2
            fi
            case "$sub" in
                status) py_cli person-status --request="${ids[0]}" ;;
                handover) py_cli person-handover --request="${ids[0]}" ;;
                run) _person_run "${ids[0]}" ;;
            esac ;;
    esac
}

# The run of a confirmed request (lib/person.py): py_cli plans the module steps and
# checks every answer, this loop runs each step as `docker compose run --rm -T` of the
# declared service in the add-on's own project, standard input closed, its answer into the
# run folder. The run folder is private to this account (mktemp -d, mode 0700) and is
# removed when the command ends.
_person_run() {
    local request="$1"
    local work
    work="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/papaia-person.XXXXXX")"
    # shellcheck disable=SC2064  # the folder is fixed now, on purpose
    trap "rm -rf '$work'" EXIT
    py_cli person-begin --work="$work" --request="$request" || exit 2
    local line rc=0 status addon_name addon_path
    local -a code=() parts=()
    while :; do
        line="$(py_cli person-next --work="$work" ${code[@]+"${code[@]}"})" || exit 2
        [ -n "$line" ] || break
        IFS=$'\t' read -r -a parts <<< "$line"
        addon_name="${parts[0]}"
        status=0
        if [ "$addon_name" = "core:work" ] || [ "$addon_name" = "core:memory" ]; then
            # Core services (lib/person.py, CORE_ACTIONS): the core's compose files, and
            # nothing that runs is started or recreated for them.
            info "  ${addon_name#core:}: ${parts[$((${#parts[@]} - 1))]}"
            _core_compose_args 0
            (umask 077 && docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} \
                run --rm -T --no-deps "${parts[@]:1}" < /dev/null > "$work/step.out") \
                || status=$?
        else
            addon_path="$(_addon_path "$addon_name")" || exit 2
            info "  addon $addon_name: ${parts[$((${#parts[@]} - 1))]}"
            (umask 077 && _addon_compose run "$addon_name" "$addon_path" --rm -T \
                "${parts[@]:1}" < /dev/null > "$work/step.out") || status=$?
        fi
        code=(--exit-code="$status")
    done
    py_cli person-finish --work="$work" || rc=$?
    exit "$rc"
}

# papaia-ctl person verify-erasures [--json] [--since=TIME] | --ack --reason=TEXT
# Whether data of erased persons is back (lib/erasure_verify.py): reads the journals at
# the backup target, Keycloak and the add-ons' `erasure-verify` checks. Exit 0 nothing
# back, 1 findings, 2 not every part could be checked.
_person_verify_cli() {
    local config_dir="$DEFAULT_CONFIG_DIR" ack=0 reason="" reason_set=0
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            --json) flags+=(--json) ;;
            --since=*) flags+=("$1") ;;
            --ack) ack=1 ;;
            --reason=*) reason="${1#*=}"; reason_set=1 ;;
            *) error "Unknown option for person verify-erasures: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ "$ack" -eq 1 ]; then
        if [ "$reason_set" -eq 0 ] || [ "${#flags[@]}" -ne 0 ]; then
            error "person verify-erasures --ack takes --reason=TEXT and nothing else."
            exit 2
        fi
        py_cli erasure-verify-ack --reason="$reason"
        return
    fi
    if [ "$reason_set" -eq 1 ]; then
        error "--reason belongs to --ack."
        exit 2
    fi
    local rc=0
    ( _person_verify ${flags[@]+"${flags[@]}"} ) || rc=$?
    exit "$rc"
}

# One run in a subshell of its own (its EXIT trap removes the run folder and leaves the
# caller's trap alone): py_cli plans the add-on checks, this loop runs each as `docker
# compose run --rm -T` of the declared service with standard input closed, and py_cli
# compares and records. Flags: --json, --since=TIME, --trigger=T, --restore-point=ID.
_person_verify() {
    local work
    work="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/papaia-verify.XXXXXX")"
    # shellcheck disable=SC2064  # the folder is fixed now, on purpose
    trap "rm -rf '$work'" EXIT
    local -a plan_flags=() finish_flags=() parts=()
    local arg
    for arg in "$@"; do
        case "$arg" in
            --json) finish_flags+=(--json) ;;
            *) plan_flags+=("$arg") ;;
        esac
    done
    local steps line name path status
    local plan_rc=0
    steps="$(py_cli erasure-verify-plan --work="$work" ${plan_flags[@]+"${plan_flags[@]}"})" \
        || plan_rc=$?
    # 3: a run after a restore on an installation without the erasure journal.
    [ "$plan_rc" -eq 0 ] || exit "$plan_rc"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        IFS=$'\t' read -r -a parts <<< "$line"
        name="${parts[0]}"
        status=0
        if path="$(_addon_path "$name")"; then
            [ "${#finish_flags[@]}" -eq 0 ] && info "  add-on $name: erasure-verify"
            (umask 077 && _addon_compose run "$name" "$path" --rm -T "${parts[@]:1}" \
                < /dev/null > "$work/$name.out") || status=$?
        else
            status=125
        fi
        printf '%s\n' "$status" > "$work/$name.rc"
    done <<< "$steps"
    py_cli erasure-verify-finish --work="$work" ${finish_flags[@]+"${finish_flags[@]}"}
}

# After restore, rollback and recover-snapshot, once the stack is up: $1 the trigger,
# $2 the restore point (empty for recover-snapshot). Findings hold the start gate closed
# (lib/erasure_verify.py). _ERASURE_PROBLEM then says what the state of the platform is, and
# the command that ran it repeats that and ends with another status than 0; empty when there
# is nothing to do. Only with the lifecycle profile, which keeps the erasure journal.
_erasure_verify_after() {
    local trigger="$1" point="${2:-}"
    local -a flags=(--trigger="$trigger")
    [ -n "$point" ] && flags+=(--restore-point="$point")
    local rc=0
    _ERASURE_PROBLEM=""
    ( _person_verify ${flags[@]+"${flags[@]}"} ) || rc=$?
    case "$rc" in
        0|3) ;;
        2) warn "The erasure check could not check every part (see above); run"
           warn "'papaia-ctl person verify-erasures' once it is reachable." ;;
        4) _ERASURE_PROBLEM="the platform is held closed for data of erased persons"
           warn "The platform is held closed for data of erased persons (see above). Check again:"
           warn "  papaia-ctl person verify-erasures"
           warn "What is still back then: erase it again, or acknowledge:"
           warn "  papaia-ctl person verify-erasures --ack --reason=<text>" ;;
        5) _ERASURE_PROBLEM="data of erased persons is back and the platform could not be held closed"
           warn "Data of erased persons is back and the platform could not be held closed (see above):"
           warn "users may get in. Bring papaia-lifecycle up, then check again, which sets the hold:"
           warn "  papaia-ctl start"
           warn "  papaia-ctl person verify-erasures"
           warn "If the hold fails again, keep users out with 'papaia-ctl stop' until it is resolved." ;;
        *) _ERASURE_PROBLEM="the erasure check did not finish"
           warn "The erasure check did not finish (exit code $rc, see above). Whether data of erased"
           warn "persons is back and whether the platform is closed is not known. Check again:"
           warn "  papaia-ctl person verify-erasures" ;;
    esac
    return 0
}

# papaia-ctl service-account list [--json] | rotate <id> [--grace=SECONDS]
# The declared service accounts; created and kept by the realm sync, so this runs where
# the realm sync runs (Keycloak's node).
cmd_service_account() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" json=0 account="" grace=""
    shift || true
    case "$sub" in
        list|rotate) ;;
        *) error "Unknown 'service-account' subcommand: '${sub:-<none>}'. Valid: list, rotate."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            --json)
                if [ "$sub" != "list" ]; then
                    error "Unknown option for service-account $sub: $1"; exit 2
                fi
                json=1 ;;
            --grace=*)
                if [ "$sub" != "rotate" ]; then
                    error "Unknown option for service-account $sub: $1"; exit 2
                fi
                grace="${1#*=}"
                if ! [[ "$grace" =~ ^[0-9]{1,2}$ ]] || [ "$grace" -gt 60 ]; then
                    error "--grace must be 0 to 60 (seconds)"; exit 2
                fi ;;
            -*) error "Unknown option for service-account $sub: $1"; exit 2 ;;
            *)
                if [ "$sub" = "rotate" ] && [ -z "$account" ]; then
                    account="$1"
                else
                    error "Unknown argument for service-account $sub: $1"; exit 2
                fi ;;
        esac
        shift
    done
    if [ "$sub" = "rotate" ] && [ -z "$account" ]; then
        error "service-account rotate needs an account: papaia-ctl service-account rotate <id>"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "'service-account' is not available in a distributed installation yet; the realm sync on Keycloak's node keeps the accounts."
        exit 2
    fi
    py_cli join-stack-network || true
    if [ "$sub" = "list" ]; then
        local -a flags=()
        [ "$json" -eq 1 ] && flags+=(--json)
        py_cli service-account-list ${flags[@]+"${flags[@]}"}
    else
        local -a flags=(--id "$account")
        [ -n "$grace" ] && flags+=(--grace "$grace")
        py_cli service-account-rotate ${flags[@]+"${flags[@]}"}
    fi
}

# The client certificates of the audit sources of the enabled core profiles ($1, else the
# installation's): issued when missing or unusable, a usable one is kept, and as root the
# folder is handed to the user of the source's services (docs/audit.md).
# A service that stopped without its certificate is restarted by Docker and reads the
# folder anew. A failure stops `start` before anything starts.
_audit_source_certs() {
    local -a flags=()
    [ -n "$1" ] && flags+=(--profiles="$1")
    if ! py_cli audit-source-certs ${flags[@]+"${flags[@]}"}; then
        error "The client certificates of the audit sources could not be issued; nothing was started."
        exit 2
    fi
}

# A service whose key belongs to another user restarts without end; only root can hand the
# files over (lib/service_files.py). Refuse before anything starts, naming the command.
_require_readable_service_files() {
    local -a flags=()
    [ -n "$1" ] && flags+=(--profiles="$1")
    py_cli service-files-check ${flags[@]+"${flags[@]}"} || exit 2
}

# --node belongs to a distributed installation; on one host it is a mistake worth naming.
_require_no_node() {
    if [ -n "$1" ]; then
        error "--node is for a distributed installation; this one runs on one host."
        exit 2
    fi
}

# start in a distributed installation: the same gate and render as on one host, then the
# nodes in order (lib/cluster.py). $1 node, $2 profiles, $3 1 for --addons, $4 1 for --force,
# $5 1 for --insecure-images
_start_distributed() {
    local node="$1" profiles="$2" addons="$3" force="$4" insecure_images="${5:-0}"
    _cluster_require_unlocked
    local -a check_flags=()
    [ "$force" -eq 1 ] && check_flags+=(--force)
    if ! py_cli addon-check ${check_flags[@]+"${check_flags[@]}"}; then
        error "Addon compatibility check failed. See 'papaia-ctl addon check', or re-run with --force to override."
        exit 2
    fi
    py_cli sync-env
    info "Rendering the configuration and the node bundles..."
    py_cli render --push-follows || exit $?
    py_cli audit-prepare
    # Mein Bereich and the connection registry run on the controller only (topology.py),
    # so the folders filled here are the ones their services mount. Unlike `up` on one host,
    # cluster-start below takes --profiles or the installation's `.env` and never an exported
    # COMPOSE_PROFILES (cluster.load), so the certificates follow the same two and no more.
    _audit_source_certs "$profiles"
    _require_readable_service_files "$profiles"
    # Every pin of the tree (the nodes start their own services) and the active add-ons,
    # each add-on with its own list.
    local verified=0
    ADDON_IMAGE_FLAGS=() ADDON_IMAGE_FILES=()
    [ "$addons" -eq 1 ] && _addon_image_flags
    ( _verify_images start "$REPO_ROOT" "" 1 "$insecure_images" \
        ${ADDON_IMAGE_FLAGS[@]+"${ADDON_IMAGE_FLAGS[@]}"} ) || verified=$?
    _addon_image_files_remove
    [ "$verified" -eq 0 ] || return 2
    local -a extra=()
    [ -n "$node" ] && extra+=(--node="$node")
    [ -n "$profiles" ] && extra+=(--profiles="$profiles")
    [ "$addons" -eq 1 ] && extra+=(--addons)
    py_cli cluster-start ${extra[@]+"${extra[@]}"} || exit $?
    # The rows the steps above wrote on other nodes (the role sync, the proxy hosts) and
    # the controller's own to papaia-audit once it answers (lib/audit_nodes.py). Rows that
    # do not go now wait; `doctor audit_outbox` of the node warns.
    py_cli audit-deliver --wait=60 --quiet || true
    # The realm's signing keys for the sign-in of agentgateway's administration UI, with
    # the profile agentgateway, from the public address as the keys below.
    local -a ui_flags=()
    [ -n "$node" ] && ui_flags+=(--node="$node")
    local ui_failed=0
    py_cli agentgateway-ui-keys ${ui_flags[@]+"${ui_flags[@]}"} || ui_failed=1
    # The realm's signing keys for papaia-audit's read API (service/token-keys.json) on the
    # controller, where papaia-audit runs, from the realm's public address: the controller
    # does not reach Keycloak's admin port on another node. Only when this start took in
    # the controller or Keycloak's node; without the keys the read API answers 503.
    local -a key_flags=(--when-audit)
    [ -n "$node" ] && key_flags+=(--node="$node")
    if ! py_cli audit-token-keys ${key_flags[@]+"${key_flags[@]}"}; then
        error "start did not complete: the realm's signing keys for papaia-audit (service/token-keys.json) could not be written, so its read API refuses every token and person requests cannot be confirmed. Once Keycloak answers at its public address, run 'papaia-ctl audit token-keys --from-issuer' to retry."
        exit 3
    fi
    if [ "$ui_failed" -ne 0 ]; then
        error "start did not complete: the realm's signing keys for agentgateway could not be written, so its administration UI may be off or refuse the sign-in. Once Keycloak answers at its public address, run 'papaia-ctl start' again."
        exit 3
    fi
    success "start complete."
}

# $1 node, $2 profiles, $3 1 for --addons, $4 1 for --clean-up
_stop_distributed() {
    local node="$1" profiles="$2" addons="$3" clean_up="$4"
    local -a extra=()
    [ -n "$node" ] && extra+=(--node="$node")
    [ -n "$profiles" ] && extra+=(--profiles="$profiles")
    [ "$clean_up" -eq 1 ] && extra+=(--clean-up)
    [ "$addons" -eq 1 ] && extra+=(--addons)
    py_cli cluster-stop ${extra[@]+"${extra[@]}"} || exit $?
    success "stop complete."
}


_provisioning_step() {
    local step="$1"
    shift
    local config_dir="$DEFAULT_CONFIG_DIR"
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for $step: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli join-stack-network || true
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        # The step runs where its service runs: the node of every proxy, Keycloak's node.
        local service="nginx" owners owner rc=0
        [ "$step" = "keycloak-role-sync" ] && service="keycloak"
        # Checked rather than left to `set -e`, which does not apply in the `||` list of a
        # caller: a topology that cannot be read is no installation without the service.
        owners="$(py_cli topology-node-of --service="$service")" || exit 3
        owners="${owners//$'\r'/}"
        if [ -z "$owners" ]; then
            # As on one host: nothing to provision for a service the installation does not
            # run (an external proxy, an external identity provider).
            info "$step skipped: this installation does not run $service."
            return 0
        fi
        while IFS= read -r owner; do
            [ -z "$owner" ] && continue
            py_cli node-exec --name="$owner" hook "$step" || rc=$?
        done <<< "$owners"
        return "$rc"
    fi
    # The step's own exit status is the command's, so a retry that fails is visible.
    py_cli "$step"
}

# The profiles of the optional modules. `stop --volumes` deletes data, so it is limited to
# these: the always-on services (Keycloak, LiteLLM ...), the mandatory components (Mein
# Bereich) and the manager keep theirs. The same set as the profiles of lib/modules.py's
# MODULES that are not mandatory, and the profiles that follow from web search
# (tests/test_stop_volumes.py).
_VOLUME_DELETE_PROFILES="librechat litellm localai web-search web-search-mcp librechat-websearch rag smtp voice knowledge-map connect memory sandbox"

_require_deletable_profiles() {
    local profiles="$1" profile allowed
    local -a names
    IFS=',' read -r -a names <<< "$profiles"
    for profile in ${names[@]+"${names[@]}"}; do
        allowed=0
        for known in $_VOLUME_DELETE_PROFILES; do
            [ "$profile" = "$known" ] && allowed=1
        done
        if [ "$allowed" -eq 0 ]; then
            error "--volumes deletes data and is limited to the optional modules"
            error "  ($_VOLUME_DELETE_PROFILES); '$profile' is not one of them."
            exit 2
        fi
    done
}

# The compose files of the core for `stop` and `down`, in CORE_STOP_FILES. The processor of
# the memory behind agentgateway joins an active profile in the generated override alone:
# without that file `stop` would leave it running.
CORE_STOP_FILES=()
_core_stop_files() {
    CORE_STOP_FILES=(-f "$COMPOSE_FILE")
    local f
    f="$(_core_gateway_override)"
    [ -z "$f" ] || CORE_STOP_FILES+=(-f "$f")
}

# `down` of the whole core for `stop --clean-up` without --profiles, volumes kept. The env
# file's profiles leave out a service whose profile was switched off while it ran, so every
# profile the compose files declare is named (as in _uninstall_clean_up_core). Without that
# list, or with one that does not go down, the profiles of the env file count as before.
# $1 = the core env file.
_core_down_all() {
    local env_file="$1" declared=""
    local -a files=(${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file")
    declared="$(docker compose ${files[@]+"${files[@]}"} config --profiles 2>/dev/null \
        | tr -d '\r' | sed '/^$/d' | paste -sd, -)" || declared=""
    if [ -n "$declared" ]; then
        COMPOSE_PROFILES="$declared" docker compose ${files[@]+"${files[@]}"} down && return 0
    fi
    warn "Containers of a profile that was switched off may still run."
    docker compose ${files[@]+"${files[@]}"} down
}

# The networks of the core's own Compose project that `down` left: a generated override
# declares some, and the render removes it with its profile. A network still in use stays.
# $1 = the core env file.
_core_networks_left() {
    local project listing owner name label="com.docker.compose.project"
    project="${COMPOSE_PROJECT_NAME:-$(_env_file_value "$1" COMPOSE_PROJECT_NAME)}"
    [ -n "$project" ] || return 0
    listing="$(docker network ls --filter "label=$label=$project" \
        --format "{{.Label \"$label\"}}"$'\t'"{{.Name}}")" || return 0
    while IFS=$'\t' read -r owner name; do
        # Filtered by the label already; checked again, as in _uninstall_clean_up_core.
        [ "$owner" = "$project" ] && [ -n "$name" ] || continue
        if docker network rm "$name" < /dev/null > /dev/null 2>&1; then
            info "Removed network $name"
        else
            info "Network $name stays: it is in use."
        fi
    done <<< "${listing//$'\r'/}"
}

cmd_stop() {
    local config_dir="$DEFAULT_CONFIG_DIR" clean_up=0 addons=0 profiles="" volumes=0 node="" data_left=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --clean-up) clean_up=1 ;;
            --volumes) volumes=1 ;;
            --addons) addons=1 ;;
            --profiles=*) profiles="${1#*=}" ;;
            --node=*) node="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for stop: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    local env_file="$REPO_ROOT/src/.env"
    profiles="$(_complete_profiles "$profiles" "$CONFIG_DIR/.env" stop)"

    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        if [ "$volumes" -eq 1 ]; then
            error "--volumes is not available for a distributed installation: run"
            error "'papaia-ctl stop --clean-up --profiles=LIST' and delete the volumes on the node."
            exit 2
        fi
        _stop_distributed "$node" "$profiles" "$addons" "$clean_up"
        return
    fi
    _require_no_node "$node"

    # Deleting volumes is only ever scoped: it needs the containers removed with them, and the
    # profiles that say whose.
    if [ "$volumes" -eq 1 ]; then
        if [ "$clean_up" -ne 1 ] || [ -z "$profiles" ]; then
            error "--volumes needs --clean-up and --profiles=LIST: it deletes the data of exactly"
            error "the named profiles."
            exit 2
        fi
        _require_deletable_profiles "$profiles"
    fi

    # Before the addons, so an unresolvable profile set aborts the whole command
    # instead of leaving the addons stopped and the core untouched.
    if [ -n "$profiles" ]; then
        _require_profiles_resolve "$profiles" "$env_file" -f "$COMPOSE_FILE"
    fi

    _core_stop_files

    local purge_native=0
    [ "$clean_up" -eq 1 ] && [ "$volumes" -eq 1 ] && purge_native=1
    _localai_native_stop "$profiles" "$purge_native"

    if [ "$addons" -eq 1 ]; then
        info "Stopping active addons..."
        if [ "$clean_up" -eq 1 ]; then
            _addon_compose_all down
        else
            _addon_compose_all stop
        fi
        # The catalog keeps the add-ons, marked stopped; a catalog that cannot be
        # rendered does not undo the stop.
        py_cli addon-state --all --state=stopped || warn "The platform catalog was not updated."
    fi

    if [ "$clean_up" -eq 1 ]; then
        if [ -n "$profiles" ] && [ "$volumes" -eq 1 ]; then
            # `down -v` with the profiles applied removes the volumes of the services of those
            # profiles only, anonymous ones included (a Redis or Postgres image declares one).
            # The profile set was resolved above: an unresolvable one would make compose
            # derive its targets from the project's running containers instead.
            # What it leaves, or has to leave, is settled by _purge_volumes.
            local plan
            if ! plan="$(_purge_plan --profiles="$profiles")"; then
                error "Cannot tell which volumes belong to these profiles (see above). None was removed."
                exit 3
            fi
            local -a stop_files=(${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file")
            if _purge_spares "$plan"; then
                COMPOSE_PROFILES="$profiles" docker compose ${stop_files[@]+"${stop_files[@]}"} rm --stop --force --volumes
                COMPOSE_PROFILES="$profiles" docker compose ${stop_files[@]+"${stop_files[@]}"} down
            else
                COMPOSE_PROFILES="$profiles" docker compose ${stop_files[@]+"${stop_files[@]}"} down --volumes
            fi
            _purge_volumes --profiles="$profiles" || data_left=$?
        elif [ -n "$profiles" ]; then
            COMPOSE_PROFILES="$profiles" docker compose ${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file" down
        else
            _core_down_all "$env_file"
        fi
        # As in uninstall: the core is attached to networks of its add-ons, so their `down`
        # above left those networks in place ("Resource is still in use"). With the core's
        # containers gone, a second `down` of every active add-on removes them; one that a
        # core service outside --profiles still uses stays, and Compose says so.
        if [ "$addons" -eq 1 ]; then
            info "Removing the addon networks the core was attached to..."
            _addon_compose_all down
        fi
        [ -n "$profiles" ] || _core_networks_left "$env_file"
        if [ "$data_left" -ne 0 ]; then
            error "The containers are removed, but not all of the data (see above)."
            exit "$data_left"
        fi
    else
        if [ -n "$profiles" ]; then
            COMPOSE_PROFILES="$profiles" docker compose ${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file" stop
        else
            docker compose ${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file" stop
        fi
    fi
    success "stop complete."
}

# Commands a distributed installation does not offer: they would act on the controller
# alone and leave the other nodes behind. $1 = the command, rest = what to do instead.
_refuse_distributed() {
    local command="$1"; shift
    local mode
    mode="$(_topology_mode)" || exit 3
    [ "$mode" = "distributed" ] || return 0
    error "'papaia-ctl $command' is not available for a distributed installation."
    local line
    for line in "$@"; do
        error "$line"
    done
    exit 2
}

cmd_uninstall() {
    local config_dir="$DEFAULT_CONFIG_DIR" clean_up=0 addons=0 non_interactive=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --clean-up) clean_up=1 ;;
            --addons) addons=1 ;;
            -y|--yes) non_interactive=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for uninstall: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _refuse_distributed uninstall \
        "Stop it with 'papaia-ctl stop --clean-up', remove the user and the directory on every" \
        "node, and delete $CONFIG_DIR by hand once nothing in it is needed any more."

    warn "This will stop and remove all core containers and permanently delete $CONFIG_DIR."
    if [ "$clean_up" -eq 1 ]; then
        warn "  --clean-up: all volumes and networks of the core will also be removed, those"
        warn "  of switched-off profiles included, and the models of a native LocalAI."
    fi
    if [ "$addons" -eq 1 ]; then
        warn "  --addons: active addon containers will also be stopped and removed."
    fi

    if [ "$non_interactive" -eq 0 ] && is_tty; then
        if ! confirm "Proceed with uninstall?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    local env_file="$REPO_ROOT/src/.env"

    # While $CONFIG_DIR still says where the native LocalAI lives.
    if [ -f "$CONFIG_DIR/.env" ]; then
        local -a native_flags=()
        [ "$clean_up" -eq 1 ] && native_flags+=(--purge)
        if ! py_cli localai-native-uninstall ${native_flags[@]+"${native_flags[@]}"}; then
            warn "The native LocalAI was not removed completely (see above)."
        fi
    fi

    # The add-ons' `down`; with --clean-up their volumes go as well.
    local addons_down=0 addon_data_left=0
    if [ "$addons" -eq 1 ] && [ -f "$CONFIG_DIR/deployment.yaml" ]; then
        info "Stopping and removing active addon containers..."
        if [ "$clean_up" -eq 1 ]; then
            local addon_name
            while IFS= read -r addon_name; do
                [ -n "$addon_name" ] || continue
                info "  addon $addon_name: docker compose down -v"
                _addon_down_purge "$addon_name" "$(_addon_path "$addon_name")" || addon_data_left=1
            done < <(py_cli active-addons 2>/dev/null)
        else
            _addon_compose_all down
        fi
        addons_down=1
    fi

    if [ -f "$COMPOSE_FILE" ] && [ -f "$env_file" ]; then
        info "Stopping and removing core containers..."
        if [ "$clean_up" -eq 1 ]; then
            _uninstall_clean_up_core "$env_file" || exit 1
        else
            _core_stop_files
            docker compose ${CORE_STOP_FILES[@]+"${CORE_STOP_FILES[@]}"} --env-file "$env_file" down
        fi
        # The core is attached to networks of its add-ons, so the add-ons' `down` above
        # left those networks in place ("Resource is still in use"), and the core's own
        # clean-up removes only what carries the core's project label. With the core
        # containers gone, a second `down` of every active add-on removes them.
        if [ "$addons_down" -eq 1 ]; then
            info "Removing the addon networks the core was attached to..."
            _addon_compose_all down
        fi
    fi
    if [ "$addon_data_left" -ne 0 ]; then
        error "Not all of the data of the add-ons was removed (see above); $CONFIG_DIR was kept."
        error "Run 'papaia-ctl uninstall --clean-up --addons' again after that, or without --clean-up"
        error "to leave these volumes."
        exit 1
    fi

    # A timer of 'checks timer enable' would keep running without its configuration.
    if compgen -G '/etc/systemd/system/papaia-checks-*.service' >/dev/null \
        && [ -f "$CONFIG_DIR/.env" ]; then
        py_cli checks --action=uninstall || warn "The check timer could not be looked at."
    fi

    if [ -d "$CONFIG_DIR" ]; then
        info "Deleting $CONFIG_DIR..."
        if ! _remove_config_dir "$CONFIG_DIR"; then
            exit 1
        fi
    fi
    success "uninstall complete."
}

# Prints the value of KEY ($2) in the env file $1 as lib/common.py parse_env_file reads it:
# the last `KEY=value` line wins, blanks around key and value and one pair of surrounding
# quotes are dropped; nothing when the file or the key is missing.
_env_file_value() {
    local file="$1" key="$2" line k value=""
    [ -f "$file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        case "$line" in ""|"#"*) continue ;; *=*) ;; *) continue ;; esac
        k="${line%%=*}"
        k="${k%"${k##*[![:space:]]}"}"
        [ "$k" = "$key" ] || continue
        value="${line#*=}"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        if [ "${#value}" -ge 2 ]; then
            case "$value" in \"*\"|\'*\') value="${value:1:${#value}-2}" ;; esac
        fi
    done < "$file"
    printf '%s' "$value"
}

# `uninstall --clean-up` for the core: everything of the installation's Compose project goes,
# also what belongs to a profile switched off before. A plain `down -v` knows only the
# services of the profiles enabled in the env file, so the volumes of a switched-off profile
# (the connection registry's database and keys, for one) stayed.
#
# 1. `down -v --remove-orphans` with every profile the compose files declare (the list from
#    `docker compose config --profiles`, which Compose 2.20.0 has; `COMPOSE_PROFILES=*` is
#    not relied on) and the core overrides `start` uses.
# 2. Every volume that still carries the label com.docker.compose.project=<the project of the
#    env file>, or carries no label and is declared by the compose files of the core (a
#    restore made its volumes that way), is removed one by one and named (_purge_volumes).
# 3. The same for every network with that label. Nothing else is touched, nothing is pruned.
# A resource that cannot be removed is named with the command that removes it; the others
# are still removed, and the function returns 1 so the configuration stays for another run.
# $1 = the core env file.
_uninstall_clean_up_core() {
    local env_file="$1" profiles project
    _core_overrides quiet
    # Never empty, but written like every array expansion here, for bash 3.2.
    local -a files=(-f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"} --env-file "$env_file")

    if ! profiles="$(docker compose ${files[@]+"${files[@]}"} config --profiles)"; then
        error "Could not list the profiles of the core compose files; nothing was removed."
        return 1
    fi
    profiles="$(printf '%s\n' "$profiles" | tr -d '\r' | sed '/^$/d' | paste -sd, -)"
    # Called in an `||` list, where `set -e` does not apply: every step checks itself.
    local plan
    if ! plan="$(_purge_plan)"; then
        error "Cannot tell which volumes belong to the core (see above); nothing was removed."
        return 1
    fi
    # -v could delete one that has to stay (lib/purge_volumes.py).
    local -a down=(down -v --remove-orphans)
    if _purge_spares "$plan"; then
        down=(down --remove-orphans)
        COMPOSE_PROFILES="$profiles" docker compose ${files[@]+"${files[@]}"} rm --stop --force --volumes \
            || warn "The anonymous volumes of the core were not removed."
    fi
    # Set even when empty: an empty list then overrides the env file's own selection too.
    if ! COMPOSE_PROFILES="$profiles" docker compose ${files[@]+"${files[@]}"} ${down[@]+"${down[@]}"}; then
        error "'docker compose down -v' failed for the core; nothing else was removed."
        return 1
    fi

    # The project is COMPOSE_PROJECT_NAME of the env file Compose was given (the compose
    # file sets no `name:`), "papaia" when unset, as the backup reads it. Not
    # `docker compose config`: with every profile on, it needs the env files of profiles
    # never set up, which do not exist (`down` does not read them).
    project="$(_env_file_value "$env_file" COMPOSE_PROJECT_NAME)"
    [ -n "$project" ] || project="papaia"
    if ! [[ "$project" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]]; then
        error "Could not tell the Compose project of this installation (got '${project}');"
        error "its volumes and networks were not removed. List them with:"
        error "  docker volume ls --filter label=com.docker.compose.project=<project>"
        return 1
    fi

    local label="com.docker.compose.project=$project" listing owner name failed=0
    local -a removed=()
    _purge_volumes || failed=1
    if ! listing="$(docker network ls --filter "label=$label" \
            --format "{{.Label \"com.docker.compose.project\"}}"$'\t'"{{.Name}}")"; then
        error "Could not list the networks of project $project."
        error "  List them with: docker network ls --filter $label"
        failed=1
        listing=""
    fi
    while IFS=$'\t' read -r owner name; do
        # The listing is filtered by the label already; checking it again keeps a
        # network of another project out even if the filter was not applied.
        [ "$owner" = "$project" ] && [ -n "$name" ] || continue
        if docker network rm "$name" >/dev/null; then
            removed+=("network $name")
        else
            error "Could not remove network $name of project $project."
            error "  Remove it with: docker network rm $name"
            failed=1
        fi
    done < <(printf '%s\n' "$listing" | tr -d '\r')

    if [ "${#removed[@]}" -gt 0 ]; then
        info "Removed what was left of project $project:"
        local item
        for item in ${removed[@]+"${removed[@]}"}; do
            info "  $item"
        done
    fi
    if [ "$failed" -ne 0 ]; then
        error "Not everything of project $project was removed (see above); $CONFIG_DIR was kept."
        error "Run 'papaia-ctl uninstall --clean-up' again once the named resources are free."
        return 1
    fi
    return 0
}

# Deletes the configuration directory. Containers write some of their bind-mounted data as
# root (Nginx Proxy Manager's `infra/nginx/nginx-data/`, for one), which a non-root
# operator cannot delete. What is left after the first attempt is deleted the way it was
# written: by a short-lived container that mounts the directory. If that is not possible
# either, the leftover path and the command that removes it are named.
_remove_config_dir() {
    local dir="$1" physical
    rm -rf "$dir" 2>/dev/null || true
    [ -e "$dir" ] || return 0

    physical="$(_physical_path "$dir")" || physical=""
    case "$physical" in
        "")
            error "Could not delete $dir completely; refusing to clean it up through a container."
            error "Remove it by hand: sudo rm -rf '$dir'"
            return 1
            ;;
        /)
            error "$dir is the root directory; refusing to delete what is left in it."
            return 1
            ;;
    esac
    if _contains_path "$physical" "${HOME:-}"; then
        error "$dir is or contains the home directory; refusing to delete what is left in it."
        return 1
    fi
    if _contains_path "$physical" "${REPO_ROOT:-}"; then
        error "$dir is or contains the papaia checkout; refusing to delete what is left in it."
        return 1
    fi

    info "Some files in $dir belong to root (written by containers); deleting them through a container..."
    if command -v docker >/dev/null 2>&1 \
        && _docker_run --network none -v "$(_docker_hostpath "$physical"):/target" \
            "$BACKUP_IMAGE" find /target -mindepth 1 -delete; then
        rm -rf "$dir" 2>/dev/null || true
    fi
    if [ -e "$dir" ]; then
        error "Could not delete $dir completely."
        error "Remove what is left with: sudo rm -rf '$dir'"
        return 1
    fi
    return 0
}

# True when the physical path of $2 is $1 (a path from _physical_path) or lies below it.
# An empty or unresolvable $2 contains nothing.
_contains_path() {
    local outer="$1" inner
    [ -n "$2" ] || return 1
    inner="$(_physical_path "$2")" || return 1
    [ "$inner" = "$outer" ] && return 0
    case "$inner" in "$outer"/*) return 0 ;; esac
    return 1
}

# Prints the physical path of directory $1. `pwd -P` keeps a leading `//` (POSIX leaves
# its meaning to the system), while Linux and Docker read it as `/`: without collapsing
# it, `//` or `//home` would slip past the guards above and still be mounted as `/` or
# `/home`.
_physical_path() {
    local path
    path="$(cd "$1" 2>/dev/null && pwd -P)" || return 1
    while [ "${path#//}" != "$path" ]; do
        path="${path#/}"
    done
    printf '%s' "$path"
}

# The setup gate of every command that needs one. A configuration this host account cannot
# read is not a missing setup: the gate then names the path and the account, so nobody is
# sent to run setup over an installation that is there. $1 (optional) replaces the hint
# for that case, for a command with a more specific way in (pairing: sudo).
_require_setup_done() {
    local unreadable
    if unreadable="$(_setup_unreadable_path)"; then
        error "Cannot read $unreadable as $(_host_account): permission denied."
        error "${1:-This command reads the configuration of the installation: run it as the host account that ran 'papaia-ctl setup', or through sudo.}"
        exit 2
    fi
    if [ ! -f "$CONFIG_DIR/.env" ] || [ ! -f "$CONFIG_DIR/deployment.yaml" ]; then
        error "No setup found at $CONFIG_DIR. Run 'papaia-ctl setup' first."
        exit 2
    fi
}

# Prints what keeps this host account from reading the setup in $CONFIG_DIR and succeeds:
# the configuration directory or a directory above it that it cannot search, or a `.env`
# or `deployment.yaml` it cannot read. Fails and prints nothing when all of that can be
# read, also when there is no setup. `[ -f ]` alone is false in both cases.
_setup_unreadable_path() {
    local dir="$CONFIG_DIR" parent name
    if [ -d "$dir" ]; then
        if [ ! -x "$dir" ] || [ ! -r "$dir" ]; then
            printf '%s' "$dir"
            return 0
        fi
        for name in .env deployment.yaml; do
            if [ -e "$dir/$name" ] && [ ! -r "$dir/$name" ]; then
                printf '%s' "$dir/$name"
                return 0
            fi
        done
        return 1
    fi
    # Not to be seen as a directory: it is missing, or a directory above it cannot be
    # searched. The nearest directory above it that can be seen decides.
    while parent="$(dirname "$dir")" && [ "$parent" != "$dir" ]; do
        if [ -d "$parent" ]; then
            [ -x "$parent" ] && return 1
            printf '%s' "$parent"
            return 0
        fi
        dir="$parent"
    done
    return 1
}

# The host account this command runs as, for messages.
_host_account() {
    id -un 2>/dev/null || id -u
}

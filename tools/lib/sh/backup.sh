# shellcheck shell=bash
# papaia-ctl — backup / restore commands.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# Sidecar image used to tar/untar volumes and host directories. Pinned to a
# version and its digest so neither a moved tag nor a new release can change
# archive behaviour; lib/node_shell.py pins the same image.
BACKUP_IMAGE="alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

# ─────────────────────────────────────────────────────────────────────────
# Pause bookkeeping
#
# Backups run hot, so a volume is archived while its containers are alive.
# Tarring a live PGDATA/WiredTiger directory copies files mid-transaction; a
# brief `docker pause` freezes the writers for the duration of the archive
# without stopping or restarting anything. Every container paused here MUST be
# unpaused again on every path -- success, tar failure, or Ctrl-C -- which is
# what _PAUSED_CONTAINERS plus the EXIT/INT/TERM trap guarantee.
# ─────────────────────────────────────────────────────────────────────────
_PAUSED_CONTAINERS=()
_BACKUP_TMPFILES=()

# ID of the restore point written by the last cmd_backup call in this process.
# `upgrade` reads it to name the point an operator can fall back to.
LAST_BACKUP_ID=""
# How the last cmd_backup call ended: ok, partial or failed, and how many artifacts it could
# not write (a partial point also arises from an erasure mirror that did not answer, with
# none failed). `upgrade` does not go on with an R0 that lacks an artifact.
LAST_BACKUP_RESULT=""
LAST_BACKUP_FAILED=0
LAST_BACKUP_FAILED_LIST=""

_unpause_all() {
    local cid
    if [ ${#_PAUSED_CONTAINERS[@]} -gt 0 ]; then
        for cid in ${_PAUSED_CONTAINERS[@]+"${_PAUSED_CONTAINERS[@]}"}; do
            docker unpause "$cid" >/dev/null 2>&1 || true
        done
        _PAUSED_CONTAINERS=()
    fi
    return 0
}

_backup_cleanup() {
    _unpause_all
    _restore_close_pending
    local f
    if [ ${#_BACKUP_TMPFILES[@]} -gt 0 ]; then
        for f in ${_BACKUP_TMPFILES[@]+"${_BACKUP_TMPFILES[@]}"}; do
            [ -f "$f" ] && rm -f "$f"
        done
        _BACKUP_TMPFILES=()
    fi
    return 0
}

# Pause every currently running container in the given ID list.
_pause_containers() {
    local cid state
    for cid in "$@"; do
        [ -z "$cid" ] && continue
        state="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || true)"
        # Only "running" is worth pausing: a container already paused by the
        # operator must stay paused when we are done, and a stopped one has no
        # writers to freeze.
        [ "$state" = "running" ] || continue
        if docker pause "$cid" >/dev/null 2>&1; then
            _PAUSED_CONTAINERS+=("$cid")
        fi
    done
    return 0
}

_containers_using_volume() {
    docker ps -q --filter "volume=$1" 2>/dev/null || true
}

# With --no-restart: the database of a core module whose replay the restore leaves due is
# stopped before its volume $1 is written, with the services on it. Non-zero for every other
# volume, which is written as it is.
_restore_stop_journaled() {
    local volume="$1" services=""
    case "$volume" in *_work-pgdata | *_qdrant-storage) ;; *) return 1 ;; esac
    if ! services="$(py_cli core-journal-restore-services --volume="$volume" | tr -d '\r')"; then
        warn "Which services run on $volume cannot be told (see above)."
        return 0
    fi
    [ -n "$services" ] || return 1
    info "  stopping $services before $volume is written"
    _core_compose_args 0
    # shellcheck disable=SC2086  # the service names are single words
    docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} stop $services \
        < /dev/null || warn "Could not stop $services."
}

_containers_of_project() {
    docker ps -q --filter "label=com.docker.compose.project=$1" 2>/dev/null || true
}

# ─────────────────────────────────────────────────────────────────────────
# Host path handling
#
# `docker run -v` needs a path the Docker daemon understands. Under Git Bash
# a checkout lives at /c/Projects/..., which the daemon cannot resolve, and
# MSYS additionally rewrites container-side paths like /volume into a Windows
# path unless MSYS_NO_PATHCONV is set.
# ─────────────────────────────────────────────────────────────────────────
_docker_hostpath() {
    local path="$1"
    # Must be absolute: docker reads a relative -v source as a *volume name*
    # and would silently mount an empty volume instead of the directory.
    case "$path" in
        /*|[A-Za-z]:[\\/]*) : ;;
        *) path="$PWD/$path" ;;
    esac
    case "$(uname -s 2>/dev/null || echo unknown)" in
        MINGW*|MSYS*|CYGWIN*)
            if command -v cygpath >/dev/null 2>&1; then
                cygpath -m "$path"
                return 0
            fi
            ;;
    esac
    printf '%s' "$path"
}

# Without its own log driver, Docker also writes everything a container prints to its
# json-file log on the host. An archive streamed to stdout would land there in clear,
# next to the sealed copy, and need several times the volume's size on disk.
_docker_run() {
    MSYS_NO_PATHCONV=1 docker run --rm --log-driver=none "$@"
}

_new_tmpfile() {
    local f
    f="$(mktemp)"
    _BACKUP_TMPFILES+=("$f")
    printf '%s' "$f"
}

# ─────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────
# $1 = backup dir, $2 = operation, $3 = restore point id, $4 = result,
# remaining args are appended verbatim as key=value details.
_backup_log() {
    local backup_dir="$1" op="$2" id="$3" result="$4"
    shift 4
    mkdir -p "$backup_dir" 2>/dev/null || true
    printf '%s %-7s id=%s result=%s %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$op" "$id" "$result" "$*" \
        >> "$backup_dir/backup.log" 2>/dev/null || true
    return 0
}

# Runs inside a command substitution, so a bare `exit` here would only kill the
# subshell -- it returns instead, and both call sites turn that into an exit.
_resolve_backup_dir() {
    local override="$1" resolved
    local -a extra=()
    [ -n "$override" ] && extra+=(--backup-dir="$override")
    if ! resolved="$(py_cli backup-dir ${extra[@]+"${extra[@]}"})"; then
        return 3
    fi
    printf '%s' "${resolved%$'\r'}"
}

# ─────────────────────────────────────────────────────────────────────────
# backup
# ─────────────────────────────────────────────────────────────────────────
cmd_backup() {
    case "${1:-}" in
        recipients|keys|target|key-check|mirror) _backup_admin "$@"; return ;;
    esac
    local config_dir="$DEFAULT_CONFIG_DIR" backup_dir="" retention="" keep="" only="" only_given=0
    local rollback_key="" exclude_volumes=""
    LAST_BACKUP_RESULT=""
    LAST_BACKUP_FAILED=0
    LAST_BACKUP_FAILED_LIST=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --backup-dir=*) backup_dir="${1#*=}" ;;
            # Volumes that can be filled again (model caches), left out on purpose; the
            # restore point does not hold them and says so (lib/backup.py).
            --exclude-volume=*) exclude_volumes="${exclude_volumes:+$exclude_volumes,}${1#*=}" ;;
            # Set by `upgrade` for its restore point R0 (lib/rollback_key.py).
            --rollback-key=*) rollback_key="${1#*=}" ;;
            --retention-period-days=*) retention="${1#*=}" ;;
            --keep=*) keep="${1#*=}" ;;
            --only=*) only="${1#*=}"; only_given=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for backup: $1"; exit 2 ;;
        esac
        shift
    done
    if [ -n "$retention" ] && ! [[ "$retention" =~ ^[0-9]+$ ]]; then
        error "--retention-period-days must be a whole number of days (got: $retention)"
        exit 2
    fi
    if [ -n "$keep" ] && ! [[ "$keep" =~ ^[1-9][0-9]{0,3}$ ]]; then
        error "--keep must be the number of restore points to keep, 1 or more (got: $keep)"
        exit 2
    fi
    # An empty --only= is a mistake worth stopping on: quietly backing up the
    # whole stack is the opposite of what the caller asked for.
    if [ "$only_given" -eq 1 ] && [ -z "$only" ]; then
        error "--only needs at least one selector (addon:NAME, module:NAME or volume:NAME)."
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    # One correlation id for every audit row of this run (papaia.audit/1), across the
    # separate py_cli calls below; a caller such as `upgrade` may already have set one.
    if [ -z "${PAPAIA_CORRELATION_ID:-}" ]; then
        PAPAIA_CORRELATION_ID="$(py_cli new-correlation-id | tr -d '\r')" || exit 3
    fi
    export PAPAIA_CORRELATION_ID
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        if [ -n "$rollback_key" ]; then
            error "A rollback key is not available for a distributed installation."
            exit 2
        fi
        if [ -n "$exclude_volumes" ]; then
            error "--exclude-volume is not available for a distributed installation."
            exit 2
        fi
        _backup_distributed "$backup_dir" "$retention" "$only" "$only_given" "$keep"
        return
    fi

    trap _backup_cleanup EXIT INT TERM

    # No mkdir: there is no default target, and a missing directory (an unmounted share)
    # must stop the backup instead of filling the local disk (RE-33). backup-plan checks
    # the directory, its .papaia-target and the recipients before anything is written.
    backup_dir="$(_resolve_backup_dir "$backup_dir")" || exit 3
    info "Backup target: $backup_dir"

    # One docker call yields every volume with its compose project label; the
    # planner uses it to skip declared-but-absent volumes and to pick up
    # volumes of profiles that have since been disabled.
    local volumes_file
    volumes_file="$(_new_tmpfile)"
    docker volume ls --format $'{{.Label "com.docker.compose.project"}}\t{{.Name}}' \
        > "$volumes_file" 2>/dev/null || true

    # The sizes of the volumes, to say before the first byte is written that they will not
    # fit; best effort, a docker that cannot tell leaves the file empty.
    local sizes_file
    sizes_file="$(_new_tmpfile)"
    docker system df -v --format json > "$sizes_file" 2>/dev/null || true

    local plan_file
    plan_file="$(_new_tmpfile)"
    local -a plan_extra=(--volume-sizes="$sizes_file")
    [ "$only_given" -eq 1 ] && plan_extra+=(--only="$only")
    [ -n "$exclude_volumes" ] && plan_extra+=(--exclude-volume="$exclude_volumes")
    [ -n "$rollback_key" ] && plan_extra+=(--rollback-key="$rollback_key")
    # `tr -d '\r'`: on Windows the Python interpreter emits CRLF, and IFS=$'\t'
    # leaves the CR attached to the last field -- a snapshot path ending in CR
    # makes docker bind-mount (and auto-create) a second, wrong directory.
    # pipefail is set, so a failing py_cli still fails the pipeline, and its
    # status is the pipeline's: 2 means the selection cannot be met (it said why
    # on stderr and wrote nothing), anything else is a planning failure.
    local plan_rc=0
    py_cli backup-plan --backup-dir="$backup_dir" --existing-volumes="$volumes_file" \
            ${plan_extra[@]+"${plan_extra[@]}"} | tr -d '\r' > "$plan_file" || plan_rc=$?
    if [ "$plan_rc" -eq 2 ]; then
        exit 2
    elif [ "$plan_rc" -ne 0 ]; then
        error "Could not plan the backup."
        exit 3
    fi

    local snapshot="" scope="" kind archive source owner
    local total=0 failed=0
    local started=$SECONDS

    while IFS=$'\t' read -r kind archive source owner; do
        [ -z "$kind" ] && continue
        if [ "$kind" = "SNAPSHOT" ]; then
            snapshot="$archive"
            continue
        fi
        if [ "$kind" = "SCOPE" ]; then
            scope="$archive"
            info "Scope: $scope (the configuration directory and everything else is not included)"
            continue
        fi
        total=$((total + 1))
        if _backup_artifact "$snapshot" "$kind" "$archive" "$source" "$owner"; then
            printf '%s\tok\n' "$archive" >> "$snapshot/results.tsv"
        else
            printf '%s\tfailed\n' "$archive" >> "$snapshot/results.tsv"
            failed=$((failed + 1))
            LAST_BACKUP_FAILED_LIST="${LAST_BACKUP_FAILED_LIST:+$LAST_BACKUP_FAILED_LIST, }$archive"
            warn "  failed: $archive"
        fi
    done < "$plan_file"

    if [ -z "$snapshot" ]; then
        error "Backup planning produced no snapshot directory."
        exit 3
    fi

    local result="ok"
    if [ "$failed" -gt 0 ] && [ "$failed" -lt "$total" ]; then
        result="partial"
    elif [ "$failed" -gt 0 ]; then
        result="failed"
    fi

    # The erasure journal to its mirror, so a copy of this target kept outside the house
    # never outlives a deletion (BE-16, RE-86).
    if ! _erasure_mirror_sync "$backup_dir" && [ "$result" = "ok" ]; then
        result="partial"
    fi

    local summary
    if ! summary="$(py_cli backup-finish --backup-dir="$backup_dir" --snapshot="$snapshot" \
            --result="$result" | tr -d '\r')"; then
        error "Could not write the backup manifest."
        _backup_log "$backup_dir" backup "$(basename "$snapshot")" failed \
            "artifacts=$total error=\"manifest write failed\""
        exit 3
    fi

    local backup_id="" size_mb="" artifacts="" missing_dirs="" missing_count=0
    local key value
    while IFS=$'\t' read -r key value; do
        case "$key" in
            ID) backup_id="$value" ;;
            SIZE_MB) size_mb="$value" ;;
            ARTIFACTS) artifacts="$value" ;;
            MISSING_DIR)
                missing_dirs="${missing_dirs:+$missing_dirs, }$value"
                missing_count=$((missing_count + 1))
                ;;
        esac
    done <<< "$summary"

    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    LAST_BACKUP_ID="$backup_id"
    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    LAST_BACKUP_RESULT="$result"
    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    LAST_BACKUP_FAILED="$failed"

    _backup_log "$backup_dir" backup "$backup_id" "$result" \
        "artifacts=$artifacts/$total size_mb=$size_mb duration=$((SECONDS - started))s${scope:+ scope=$scope}${missing_dirs:+ missing_dirs=$missing_count}"

    if [ -n "$keep" ]; then
        info "Applying retention: keeping the $keep newest restore points..."
        local dropped
        while IFS= read -r dropped; do
            [ -z "$dropped" ] && continue
            info "  removed restore point: $dropped"
            _backup_log "$backup_dir" prune "$dropped" ok "reason=retention keep=$keep"
        done < <(py_cli backup-prune --backup-dir="$backup_dir" --keep="$keep" \
                    | tr -d '\r')
    fi

    if [ -n "$retention" ]; then
        info "Applying retention: keeping backups newer than $retention day(s)..."
        local removed
        while IFS= read -r removed; do
            [ -z "$removed" ] && continue
            info "  removed restore point: $removed"
            _backup_log "$backup_dir" prune "$removed" ok "reason=retention days=$retention"
        done < <(py_cli backup-prune --backup-dir="$backup_dir" \
                    --retention-period-days="$retention" | tr -d '\r')
    fi

    case "$result" in
        ok)      success "backup complete: $backup_id ($artifacts artifacts, ${size_mb} MB)" ;;
        partial)
            warn "backup completed with errors: $backup_id ($failed of $total artifacts failed)"
            if [ "$failed" -gt 0 ]; then
                warn "  this restore point lacks: $LAST_BACKUP_FAILED_LIST"
            fi
            ;;
        failed)  error "backup failed: $backup_id (no artifact could be written)"; exit 3 ;;
    esac
    # Last, so it is what stays on the screen. The result and the exit code do not change:
    # everything that could be reached was written.
    if [ -n "$missing_dirs" ]; then
        warn "  NOT in this restore point, not reachable from here: $missing_dirs"
        warn "  (data folders of add-ons; the warning above says what to do)"
    fi
}

# backup of a distributed installation: one restore point on this controller, every node's
# data streamed into it (lib/cluster_data.py). Sets LAST_BACKUP_ID like cmd_backup.
# $1 backup dir (may be empty), $2 retention days, $3 selection, $4 1 if --only was given
_backup_distributed() {
    local backup_dir="$1" retention="$2" only="$3" only_given="$4" keep="${5:-}"
    _cluster_require_unlocked
    local -a extra=()
    [ -n "$keep" ] && extra+=(--keep="$keep")
    [ -n "$backup_dir" ] && extra+=(--backup-dir="$backup_dir")
    [ -n "$retention" ] && extra+=(--retention-period-days="$retention")
    [ "$only_given" -eq 1 ] && extra+=(--only="$only")
    local out rc=0
    out="$(mktemp)"
    py_cli cluster-backup ${extra[@]+"${extra[@]}"} | tee "$out" || rc=$?
    local key value backup_id="" result=""
    while IFS=$'\t' read -r key value; do
        case "$key" in
            ID) backup_id="${value%$'\r'}" ;;
            RESULT) result="${value%$'\r'}" ;;
        esac
    done < "$out"
    rm -f "$out"
    [ "$rc" -eq 2 ] && exit 2
    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    LAST_BACKUP_ID="$backup_id"
    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    LAST_BACKUP_RESULT="$result"
    # A partial point of a distributed installation lacks data of a node.
    # shellcheck disable=SC2034  # read by cmd_upgrade in lib/sh/upgrade.sh
    [ "$result" = ok ] || LAST_BACKUP_FAILED=1
    case "$result" in
        ok)      success "backup complete: $backup_id" ;;
        partial) warn "backup completed with errors: $backup_id" ;;
        *)       error "backup failed${backup_id:+: $backup_id}"; exit 3 ;;
    esac
}

# After a restore, with the profile `audit` on: a source that delivered rows while the backup
# ran, or whose database alone came back, meets numbers the audit store already holds.
_restore_audit_hint() {
    local on=""
    [ -f "$CONFIG_DIR/.env" ] \
        && on="$(sed -n 's/^COMPOSE_PROFILES=//p' "$CONFIG_DIR/.env" | tail -n 1 | tr -d ' \r"'"'")"
    case ",$on," in *,audit,*) ;; *) return 0 ;; esac
    info "Audit: once the platform is up, run 'papaia-ctl doctor siem'. It names each source whose"
    info "rows papaia-audit refuses after this restore; 'papaia-ctl audit continue' stores them."
}

# cluster-restore with the operator's key on standard input, when one was given: it opens
# the point on this controller, and each node receives its own volumes (lib/cluster_data.py).
_cluster_restore() {
    if [ -n "$_RESTORE_IDENTITIES" ]; then
        printf '%s\n' "$_RESTORE_IDENTITIES" | py_cli cluster-restore --identity=- "$@"
    else
        py_cli cluster-restore "$@"
    fi
}

# restore of a distributed installation. $1 backup dir, $2 restore point, $3 selection,
# $4 1 for --no-restart, $5 1 for --restart-clean, $6 1 for -y, $7 --identity
_restore_distributed() {
    local backup_dir="$1" restore_point="$2" only="$3" no_restart="$4" restart_clean="$5"
    local assume_yes="$6" identity="${7:-}"
    if [ "$restart_clean" -eq 1 ]; then
        error "--restart-clean is not available for a distributed installation."
        exit 2
    fi
    local -a extra=()
    [ -n "$backup_dir" ] && extra+=(--backup-dir="$backup_dir")
    [ -n "$restore_point" ] && extra+=(--restore-point="$restore_point")
    [ -n "$only" ] && extra+=(--only="$only")
    # As on one host (cmd_restore): the key is read once and stays in this process.
    _RESTORE_IDENTITIES=""
    if [ -n "$identity" ]; then
        _RESTORE_IDENTITIES="$(py_cli backup-identities --identity="$identity")" || exit 2
    fi
    local plan rc=0
    # With a key, the plan also checks that it opens every archive and that none changed.
    plan="$(_cluster_restore --plan ${extra[@]+"${extra[@]}"})" || rc=$?
    [ "$rc" -ne 0 ] && exit "$rc"
    local key value restore_id=""
    local -a notes=()
    warn "This restore will overwrite:"
    while IFS=$'\t' read -r key value; do
        value="${value%$'\r'}"
        case "$key" in
            ID) restore_id="$value" ;;
            WILL) warn "  $value" ;;
            NOTE) notes+=("$value") ;;
        esac
    done <<< "$plan"
    if [ "$no_restart" -eq 1 ]; then
        warn "  --no-restart: containers are neither stopped nor started again."
    elif [ -n "$only" ]; then
        warn "  the services whose data it replaces are stopped and started again; nothing"
        warn "  else, and no other node, is touched"
    else
        warn "  every node is stopped, its data replaced and the installation started again"
    fi
    warn "  Nodes are restored one after another; their data comes from points a few"
    warn "  minutes apart, as it was archived."
    # Said before the confirmation, and with -y as well.
    for value in ${notes[@]+"${notes[@]}"}; do
        warn "$value"
    done
    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to restore without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        confirm "Proceed with restore of $restore_id?" "N" || { error "Aborted."; exit 3; }
    fi
    [ "$no_restart" -eq 1 ] && extra+=(--no-restart)
    local out
    out="$(mktemp)"
    rc=0
    _cluster_restore ${extra[@]+"${extra[@]}"} | tee "$out" || rc=$?
    _RESTORE_IDENTITIES=""
    local result=""
    while IFS=$'\t' read -r key value; do
        [ "$key" = "RESULT" ] && result="${value%$'\r'}"
    done < "$out"
    rm -f "$out"
    [ "$rc" -eq 2 ] && exit 2
    case "$result" in
        ok|partial) ;;
        *) error "restore failed: $restore_id"; exit 3 ;;
    esac
    [ "$result" = "ok" ] || warn "restore completed with errors: $restore_id"
    # The data is back, but the start or a step after it failed; the reason is above. What
    # is said below holds for the restored data all the same.
    if [ "$rc" -ne 0 ]; then
        error "The data of $restore_id is restored, but the platform is not in order (see above)."
    elif [ "$result" = "ok" ]; then
        success "restore complete: $restore_id"
    fi
    warn "Once the platform is up, 'papaia-ctl person verify-erasures' lists erased accounts"
    warn "that are back; this restore does not run it."
    warn "post-restore does not run in a distributed installation yet: sessions and"
    warn "delegations from the restore point stay usable until the realm's 'not before' is"
    warn "set and the consents of flow-engine, assist-gate and papaia-messenger-gate are"
    warn "removed in Keycloak."
    _restore_audit_hint
    [ "$rc" -eq 0 ] || exit 3
}

# The tar stream of the sidecar never touches the disk in clear: backup-seal encrypts it
# to the recipients on the way into the snapshot and refuses key material in it
# (lib/backup_crypt.py). pipefail is set, so a failing tar fails the artifact as well.
# $1 snapshot, $2 archive (relative to snapshot)
_backup_seal() {
    py_cli backup-seal --snapshot="$1" --archive="$2"
}

# $1 snapshot, $2 kind, $3 archive (relative to snapshot), $4 source, $5 owner
_backup_artifact() {
    local snapshot="$1" kind="$2" archive="$3" source="$4" owner="$5"
    local rc=0

    case "$kind" in
        volume)
            info "  volume $source ($owner)"
            # shellcheck disable=SC2046  # word splitting is the point: one arg per container id
            _pause_containers $(_containers_using_volume "$source")
            _docker_run \
                -v "${source}:/volume:ro" \
                "$BACKUP_IMAGE" tar czf - -C /volume . \
                | _backup_seal "$snapshot" "$archive" || rc=$?
            _unpause_all
            ;;
        configdir|binddir)
            local label="config dir"
            [ "$kind" = "binddir" ] && label="bind mount"
            if [ ! -d "$source" ]; then
                warn "  $label missing, skipping: $source"
                return 1
            fi
            info "  $label $source ($owner)"
            if [ "$kind" = "binddir" ]; then
                local project
                project="$(_addon_project "${owner#addon:}")" || return 1
                # shellcheck disable=SC2046
                _pause_containers $(_containers_of_project "$project")
            fi
            # The key of the test stack's hosted model never goes into an archive
            # (lib/hosted_model.py KEY_FILE); a bind mount has no such file to leave out.
            # Nor does state/ (lib/halt.py): a restore must neither lift
            # nor set the platform halt, and the rollback keys of an upgrade (state/rollback/,
            # BE-11) stay on this host. backup-seal refuses the archive should a key get through.
            local -a exclude=()
            [ "$kind" = "configdir" ] && exclude=(--exclude=./ai/litellm/test-hosted.env
                --exclude=./state)
            _docker_run \
                -v "$(_docker_hostpath "$source"):/src:ro" \
                "$BACKUP_IMAGE" tar czf - ${exclude[@]+"${exclude[@]}"} -C /src . \
                | _backup_seal "$snapshot" "$archive" || rc=$?
            _unpause_all
            ;;
        *)
            warn "  unknown artifact kind '$kind', skipping"
            return 1
            ;;
    esac
    return "$rc"
}

# ─────────────────────────────────────────────────────────────────────────
# backup recipients | keys | target | key-check
# ─────────────────────────────────────────────────────────────────────────
# Keys and the target are kept by lib/backup_crypt.py; this only maps the words of the
# command line onto it. Private keys pass through standard input or a terminal only.
_backup_admin() {
    local area="$1"; shift
    local config_dir="$DEFAULT_CONFIG_DIR" action="" name="" key="" identity="" point=""
    local backup_dir="" names="" mirror="" offsite="" mirror_given=0
    case "$area" in
        recipients|target|keys) action="${1:-}"; [ $# -gt 0 ] && shift ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --backup-dir=*) backup_dir="${1#*=}" ;;
            # The one name of the source in the restore part of the handbook (RE-88).
            --from=*)
                if [ "$area" != key-check ]; then
                    error "--from is an option of 'backup key-check'; use --backup-dir here."
                    exit 2
                fi
                backup_dir="${1#*=}"
                ;;
            --name=*) name="${1#*=}" ;;
            --key=*) key="${1#*=}" ;;
            --names=*) names="${1#*=}" ;;
            --identity=*) identity="${1#*=}" ;;
            --restore-point=*) point="${1#*=}" ;;
            --erasure-mirror=*) mirror="${1#*=}"; mirror_given=1 ;;
            --offsite-retention=*) offsite="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for backup $area: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local -a extra=()
    [ -n "$backup_dir" ] && extra+=(--backup-dir="$backup_dir")
    case "$area" in
        recipients)
            case "$action" in
                list) ;;
                add) extra+=(--name="$name" --key="$key") ;;
                remove) extra+=(--name="$name") ;;
                *) error "backup recipients list|add|remove"; exit 2 ;;
            esac
            py_cli backup-recipients "$action" ${extra[@]+"${extra[@]}"}
            ;;
        keys)
            [ "$action" = "generate" ] || { error "backup keys generate [--names=A,B]"; exit 2; }
            if [ -n "$names" ]; then
                py_cli backup-keygen --names="$names"
            else
                py_cli backup-keygen
            fi
            ;;
        target)
            case "$action" in
                init|check) ;;
                *) error "backup target init|check [--backup-dir=PATH]"; exit 2 ;;
            esac
            py_cli backup-target "$action" ${extra[@]+"${extra[@]}"}
            ;;
        mirror)
            # Without values show them; with values set them (lib/erasure_mirror.py).
            action=show
            if [ "$mirror_given" -eq 1 ]; then
                action=configure
                extra+=(--erasure-mirror="$mirror")
            fi
            if [ -n "$offsite" ]; then
                action=configure
                extra+=(--offsite-retention="$offsite")
            fi
            py_cli erasure-mirror "$action" ${extra[@]+"${extra[@]}"}
            ;;
        key-check)
            if [ -z "$identity" ]; then
                error "backup key-check needs --identity=FILE or --identity=- (standard input)."
                exit 2
            fi
            [ -n "$point" ] && extra+=(--restore-point="$point")
            py_cli backup-key-check --identity="$identity" ${extra[@]+"${extra[@]}"}
            ;;
    esac
}

# ─────────────────────────────────────────────────────────────────────────
# backup-delete
# ─────────────────────────────────────────────────────────────────────────
# Remove one or more restore points -- the snapshot directory and the
# backup.yaml entry. Every id is checked against the catalogue before anything
# is removed (delete_backups in lib/backup.py), so a single unknown id aborts
# the whole call. Nothing in the running stack is touched.
cmd_backup_delete() {
    local config_dir="$DEFAULT_CONFIG_DIR" backup_dir="" assume_yes=0
    local -a points=()
    local item
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --backup-dir=*) backup_dir="${1#*=}" ;;
            --restore-point=*)
                # Repeatable, and each value may itself be comma-separated.
                while IFS= read -r item; do
                    [ -n "$item" ] && points+=("$item")
                done < <(_split_list "${1#*=}")
                ;;
            -y|--yes) assume_yes=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for backup-delete: $1"; exit 2 ;;
        esac
        shift
    done

    if [ ${#points[@]} -eq 0 ]; then
        error "backup-delete requires --restore-point=ID (repeatable, or comma-separated)."
        exit 2
    fi

    CONFIG_DIR="$config_dir"
    _require_setup_done

    backup_dir="$(_resolve_backup_dir "$backup_dir")" || exit 3

    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to delete without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        warn "About to permanently delete ${#points[@]} restore point(s):"
        printf '  %s\n' ${points[@]+"${points[@]}"} >&2
        if ! confirm "Delete permanently?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    local -a args=()
    local p
    for p in ${points[@]+"${points[@]}"}; do
        args+=(--restore-point="$p")
    done

    # tr -d '\r': see the note in cmd_backup -- a CR on the id would otherwise
    # travel into the backup.log line and the info output.
    local removed
    if ! removed="$(py_cli backup-delete --backup-dir="$backup_dir" ${args[@]+"${args[@]}"} | tr -d '\r')"; then
        error "Could not delete the requested restore point(s)."
        exit 3
    fi

    local id count=0
    while IFS= read -r id; do
        [ -z "$id" ] && continue
        count=$((count + 1))
        _backup_log "$backup_dir" delete "$id" ok "reason=manual"
        info "  deleted restore point: $id"
    done <<< "$removed"

    success "Deleted $count restore point(s) from $backup_dir"
}

# ─────────────────────────────────────────────────────────────────────────
# restore
# ─────────────────────────────────────────────────────────────────────────
# Why the add-ons' restore steps run (lib/module_actions.py): `restore`, or `rollback` when
# an add-on rollback restores its data through restore-scoped.
RESTORE_TRIGGER="restore"

# Is there a setup in $CONFIG_DIR? Asks _require_setup_done itself, in a subshell so its
# exit only ends that. Also false for a configuration this account cannot read: cmd_restore
# tells the two apart (_setup_unreadable_path).
_restore_setup_present() {
    ( _require_setup_done ) >/dev/null 2>&1
}

cmd_restore() {
    local config_dir="$DEFAULT_CONFIG_DIR" backup_dir="" restore_point="" only=""
    local no_restart=0 restart_clean=0 list_only=0 assume_yes=0 insecure_images=0
    local identity="" host_loss=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            # The backup target to restore from (BE-18a, RE-88). --backup-dir below is the
            # older spelling, kept for callers that still pass it.
            --from=*)
                backup_dir="${1#*=}"
                if [ -z "$backup_dir" ]; then
                    error "--from needs the backup target, for example --from=/mnt/papaia-backup."
                    exit 2
                fi
                ;;
            --identity=*)
                identity="${1#*=}"
                if [ -z "$identity" ]; then
                    error "--identity needs a key file or - (the key on standard input)."
                    exit 2
                fi
                ;;
            --insecure-images) insecure_images=1 ;;
            --backup-dir=*) backup_dir="${1#*=}" ;;
            --restore-point=*) restore_point="${1#*=}" ;;
            --only=*) only="${1#*=}" ;;
            --no-restart) no_restart=1 ;;
            --restart-clean) restart_clean=1 ;;
            --list) list_only=1 ;;
            -y|--yes) assume_yes=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for restore: $1"; exit 2 ;;
        esac
        shift
    done
    # Standard input carries the key, so it cannot also carry the answer to the
    # confirmation; refuse before the key is read.
    if [ "$identity" = "-" ] && [ "$assume_yes" -eq 0 ] && [ "$list_only" -eq 0 ]; then
        error "--identity=- reads the key from standard input, which then cannot answer"
        error "the confirmation. Add -y to confirm the restore, or pass --identity=FILE."
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    # After the loss of the host there is no setup, only the target and the key: the
    # restore point brings the configuration back (BE-18a).
    if ! _restore_setup_present; then
        # A configuration this account cannot read is no lost host: the gate stops with
        # the reason, before a restore point is written over a setup that is there.
        if _setup_unreadable_path >/dev/null; then
            _require_setup_done
        fi
        if [ -z "$backup_dir" ]; then
            error "No setup found at $CONFIG_DIR. Run 'papaia-ctl setup' first, or restore"
            error "after the loss of the host with 'papaia-ctl restore --from=<target>"
            error "--identity=-' (see docs/de/wiederherstellung.md)."
            exit 2
        fi
        if [ -n "$only" ]; then
            error "Without a setup only the whole restore point can be restored (no --only)."
            exit 2
        fi
        host_loss=1
    else
        _require_setup_done
    fi
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ] && [ "$list_only" -eq 0 ]; then
        _restore_distributed "$backup_dir" "$restore_point" "$only" "$no_restart" \
            "$restart_clean" "$assume_yes" "$identity"
        return
    fi

    backup_dir="$(_resolve_backup_dir "$backup_dir")" || exit 3

    if [ "$list_only" -eq 1 ]; then
        py_cli backup-list --backup-dir="$backup_dir"
        return 0
    fi

    # A selection restores part of the snapshot and leaves the rest of the stack
    # serving. --restart-clean deletes every named volume of the projects it
    # touches, including the ones outside the selection that nothing will
    # repopulate, so the combination is data loss with extra steps.
    if [ -n "$only" ] && [ "$restart_clean" -eq 1 ]; then
        error "--restart-clean cannot be combined with --only: it would delete volumes"
        error "outside the selection that nothing in this restore point repopulates."
        exit 2
    fi

    # --no-restart wins over --restart-clean: it is the explicit "do not touch
    # the running stack" instruction, and honouring the weaker flag as well
    # would do exactly what the operator ruled out.
    if [ "$no_restart" -eq 1 ] && [ "$restart_clean" -eq 1 ]; then
        warn "--no-restart and --restart-clean given together; --no-restart takes precedence."
        restart_clean=0
    fi

    # One correlation id for every audit row of this run and for the add-ons' restore steps.
    if [ -z "${PAPAIA_CORRELATION_ID:-}" ]; then
        PAPAIA_CORRELATION_ID="$(py_cli new-correlation-id | tr -d '\r')" || exit 3
    fi
    export PAPAIA_CORRELATION_ID

    # The operator's key is read once (a protected key file asks for its passphrase once)
    # and stays in this process: piped to each Python step, never into a file, an argument
    # or the environment.
    _RESTORE_IDENTITIES=""
    if [ -n "$identity" ]; then
        _RESTORE_IDENTITIES="$(py_cli backup-identities --identity="$identity")" || exit 2
    fi

    local -a extra=()
    [ -n "$restore_point" ] && extra+=(--restore-point="$restore_point")
    [ -n "$only" ] && extra+=(--only="$only")
    [ -n "$_RESTORE_IDENTITIES" ] && extra+=(--identity=-)
    [ "$host_loss" -eq 1 ] && extra+=(--host-loss)
    # The release of the point against this checkout (RE-88).
    extra+=(--check-release)
    local plan_file
    plan_file="$(mktemp)"
    _BACKUP_TMPFILES+=("$plan_file")
    trap _backup_cleanup EXIT INT TERM
    # tr -d '\r': see the note in cmd_backup -- a CR on the last TSV field would
    # otherwise end up inside a snapshot path or a docker volume name.
    # Status 2 is a request that does not fit the restore point (a scoped backup
    # asked for as a whole); the reason is already on stderr.
    # With a key, restore-resolve also checks that it opens every archive and that none
    # changed, before anything below touches the stack.
    local resolve_rc=0
    if [ -n "$_RESTORE_IDENTITIES" ]; then
        printf '%s\n' "$_RESTORE_IDENTITIES" \
            | py_cli restore-resolve --backup-dir="$backup_dir" ${extra[@]+"${extra[@]}"} \
            | tr -d '\r' > "$plan_file" || resolve_rc=$?
    else
        py_cli restore-resolve --backup-dir="$backup_dir" ${extra[@]+"${extra[@]}"} \
            | tr -d '\r' > "$plan_file" || resolve_rc=$?
    fi
    if [ "$resolve_rc" -eq 2 ]; then
        exit 2
    elif [ "$resolve_rc" -ne 0 ]; then
        error "Could not resolve a restore point. Use 'papaia-ctl restore --list' to see what is available."
        exit 3
    fi

    local snapshot="" restore_id="" sel_profiles="" sel_addons="" has_configdir=0
    _RESTORE_ENCRYPTED=0
    _RESTORE_MARKED=0
    local kind archive target owner
    local -a kinds=() archives=() targets=() owners=()
    while IFS=$'\t' read -r kind archive target owner; do
        [ -z "$kind" ] && continue
        case "$kind" in
            SNAPSHOT) snapshot="$archive"; continue ;;
            ID) restore_id="$archive"; continue ;;
            PROFILES) sel_profiles="$archive"; continue ;;
            ADDONS) sel_addons="$archive"; continue ;;
            ENCRYPTED) _RESTORE_ENCRYPTED=1; continue ;;
        esac
        [ "$kind" = "configdir" ] && has_configdir=1
        kinds+=("$kind"); archives+=("$archive"); targets+=("$target"); owners+=("$owner")
    done < "$plan_file"

    if [ -z "$snapshot" ] || [ ${#kinds[@]} -eq 0 ]; then
        if [ -n "$only" ]; then
            error "Selection '$only' matches nothing in restore point $restore_id."
        else
            error "Restore point $restore_id contains no restorable artifacts."
        fi
        exit 3
    fi

    # Defence in depth. The grammar cannot name a configdir artifact -- it has
    # no module and no volume name to match on -- and resolve_selection asserts
    # the same thing. This is the invariant that lets a scoped restore run
    # in-process at all, so it is checked once more on the resolved set.
    if [ -n "$only" ] && [ "$has_configdir" -eq 1 ]; then
        error "A selection resolved to the configuration directory. Refusing."
        exit 2
    fi
    if [ -n "$only" ] && _list_contains "$sel_profiles" manager; then
        error "A selection resolved to the 'manager' profile. Refusing."
        exit 2
    fi

    # The teardown and the volumes below go by the project of each add-on: never the one of
    # another installation on this host.
    if [ "$host_loss" -eq 0 ]; then
        local addon_name
        while IFS= read -r addon_name; do
            addon_name="${addon_name%$'\r'}"
            [ -n "$addon_name" ] || continue
            _addon_require_own "$addon_name" || exit 2
        done < <(if [ -n "$only" ]; then _split_list "$sel_addons"
            else py_cli active-addons 2>/dev/null; fi)
    fi

    warn "Restore point $restore_id will overwrite:"
    if [ -n "$only" ]; then
        warn "  ${#kinds[@]} archived volumes / directories matching '$only'"
    else
        warn "  the config directory $CONFIG_DIR"
        warn "  ${#kinds[@]} archived volumes / directories"
    fi
    if [ "$host_loss" -eq 1 ]; then
        warn "  no setup at $CONFIG_DIR: the restore point brings the configuration back"
    fi
    if [ "$no_restart" -eq 1 ]; then
        warn "  --no-restart: containers are neither stopped nor recreated. Volumes"
        warn "  will be overwritten underneath live processes, which usually corrupts"
        warn "  both, and services keep the config files they started with."
        warn "  Stopped all the same: a database whose erasure journal the restore leaves due,"
        warn "  with its services."
    elif [ -n "$only" ]; then
        [ -n "$sel_profiles" ] && warn "  core containers in profiles: $sel_profiles (removed and recreated)"
        [ -n "$sel_addons" ] && warn "  addon containers: $sel_addons (removed and recreated)"
        warn "  everything else keeps running"
    else
        warn "  all core and addon containers (removed and recreated)"
    fi
    if [ "$restart_clean" -eq 1 ]; then
        warn "  --restart-clean: named volumes are DELETED first. Any volume not in"
        warn "  this restore point loses its data permanently. Kept: the copy of its erasure"
        warn "  journal an add-on names (label de.fidonis.erasure.volume)."
    fi
    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to restore without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        if ! confirm "Proceed with restore of $restore_id?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    local started=$SECONDS
    # For the erasure journals of the core modules (lib/core_journal.py): what was written,
    # and whether a module may still run on it.
    local restored_volumes="" core_running=0
    # Every token issued before this second belongs to the stack the restore replaces;
    # post-restore below revokes what the restore point brings back from before it.
    local since
    since="$(date +%s)"

    if [ "$host_loss" -eq 1 ]; then
        # Nothing of this installation runs here yet, and there is no configuration for
        # compose to stop it with.
        info "No setup on this host: nothing to stop."
    elif [ "$no_restart" -eq 0 ]; then
        if [ -n "$only" ]; then
            _restore_teardown_scoped "$sel_profiles" "$sel_addons"
        else
            # Told while deployment.yaml still names the add-ons installed now.
            local unheld
            if ! unheld="$(py_cli restore-unheld --backup-dir="$backup_dir" \
                    --restore-point="$restore_id" | tr -d '\r')"; then
                unheld=""
                warn "Which add-ons the restore point does not hold cannot be told (reason above);"
                warn "their networks stay."
            fi
            _restore_teardown "$restart_clean"
            _restore_drop_networks "$unheld"
        fi
    fi

    # The names uninstalled add-ons hold outlive the replacement of the configuration
    # directory: kept in state/ and merged after the last archive (lib/addon_forget.py). A
    # run cut off in between is completed by the next start.
    if [ "$has_configdir" -eq 1 ]; then
        py_cli names-restore-stash \
            || warn "Names held by uninstalled add-ons may not survive this restore."
    fi

    # Chat and model gateway data (also the request log of agentgateway) go back only
    # together with Keycloak's database when both are selected: the start gate applies their
    # journals to the accounts of that database.
    # They are written last, and not at all if the database was not written. The request log
    # comes after the chat's database, whose account ids its erasures need as well.
    local -a order=() last=() latest=()
    local i identity_selected=0 identity_written=0 chat_selected=0 chat_written=0
    for i in "${!kinds[@]}"; do
        case "${kinds[$i]}:${targets[$i]}" in
            volume:*_librechat-mongodb) chat_selected=1; last+=("$i") ;;
            volume:*_litellm-postgresql) last+=("$i") ;;
            volume:*_agentgateway-postgresql) latest+=("$i") ;;
            volume:*_keycloak-postgresql) identity_selected=1; order+=("$i") ;;
            *) order+=("$i") ;;
        esac
    done
    order+=(${last[@]+"${last[@]}"} ${latest[@]+"${latest[@]}"})

    local failed=0 keycloak_restored=0
    for i in ${order[@]+"${order[@]}"}; do
        _restore_step artifact "${targets[$i]}" begin
        if [ "$identity_selected" -eq 1 ] && [ "$chat_selected" -eq 1 ] \
            && [ "$chat_written" -eq 0 ]; then
            case "${kinds[$i]}:${targets[$i]}" in
                volume:*_agentgateway-postgresql)
                    warn "  skipped ${targets[$i]}: the chat's database was not restored, and they go back together"
                    _restore_step artifact "${targets[$i]}" failed
                    failed=$((failed + 1))
                    continue
                    ;;
            esac
        fi
        if [ "$identity_selected" -eq 1 ] && [ "$identity_written" -eq 0 ]; then
            case "${kinds[$i]}:${targets[$i]}" in
                volume:*_librechat-mongodb|volume:*_litellm-postgresql|volume:*_agentgateway-postgresql)
                    warn "  skipped ${targets[$i]}: Keycloak's database was not restored, and they go back together"
                    _restore_step artifact "${targets[$i]}" failed
                    failed=$((failed + 1))
                    continue
                    ;;
            esac
        fi
        # A scoped teardown leaves most of the stack up, so a volume can still
        # have a user here -- an override outside the selected profiles, or a
        # container the teardown could not reach. After a whole teardown a user is a
        # container of another compose project on the same Docker engine, such as the
        # installation this point was taken of while it is restored next to it (RS-2).
        # Wiping it underneath a live process corrupts both sides, so skip it and say
        # which containers hold it.
        # --no-restart leaves live processes alone, apart from those on a database whose
        # erasure journal is due after this: it is written only when they are down.
        if [ "${kinds[$i]}" = "volume" ] \
            && { [ "$no_restart" -eq 0 ] || _restore_stop_journaled "${targets[$i]}"; }; then
            local holders
            holders="$(_containers_using_volume "${targets[$i]}")"
            if [ -n "$holders" ]; then
                warn "  skipped ${targets[$i]}: still in use by $(echo "$holders" | tr '\n' ' ')"
                _restore_step artifact "${targets[$i]}" in-use
                failed=$((failed + 1))
                continue
            fi
        fi
        # Written or failed on the way: either way the database is no longer the one the
        # start gate compared with. Recorded before the first byte, so a run cut off from
        # here on leaves the plan behind: until it is narrowed, the whole journal is due.
        case "${kinds[$i]}:${targets[$i]}" in
            volume:*_keycloak-postgresql)
                if [ -f "$snapshot/${archives[$i]}" ]; then
                    if ! py_cli startgate-rewind --mark --backup-dir="$backup_dir" \
                            --restore-point="$restore_id" > /dev/null; then
                        warn "  skipped ${targets[$i]}: could not record that the start gate has to be set back"
                        _restore_step artifact "${targets[$i]}" failed
                        failed=$((failed + 1))
                        continue
                    fi
                    keycloak_restored=1
                    # Noted before the first byte: a run cut off from here on is compared
                    # by the next realm sync too.
                    py_cli restore-compare-mark \
                        || warn "The next realm sync will not compare the add-on names; see above."
                fi
                ;;
            # The same for the workplace and the search server: from here on their database
            # is no longer the one their erasure journal was applied to, and the mark below
            # comes only after all archives (lib/core_journal.py).
            volume:*_work-pgdata|volume:*_qdrant-storage)
                if [ -f "$snapshot/${archives[$i]}" ] \
                    && ! py_cli core-journal-restore-mark --volume="${targets[$i]}" \
                        --trigger="$RESTORE_TRIGGER" --restore-point="$restore_id"; then
                    warn "  skipped ${targets[$i]}: could not record that its erasure journal has to be applied"
                    _restore_step artifact "${targets[$i]}" failed
                    failed=$((failed + 1))
                    continue
                fi
                ;;
        esac
        # A volume written or failed on the way: a core module whose database is among
        # them applies its erasure journal again (lib/core_journal.py).
        [ "${kinds[$i]}" != volume ] \
            || restored_volumes+="${restored_volumes:+,}${targets[$i]}"
        if ! _restore_artifact "$snapshot" "${kinds[$i]}" "${archives[$i]}" \
                "${targets[$i]}" "${owners[$i]}"; then
            failed=$((failed + 1))
            warn "  failed: ${archives[$i]}"
            _restore_step artifact "${targets[$i]}" failed
        else
            _restore_step artifact "${targets[$i]}" ok
            case "${kinds[$i]}:${targets[$i]}" in
                volume:*_keycloak-postgresql) identity_written=1 ;;
                volume:*_librechat-mongodb) chat_written=1 ;;
            esac
        fi
    done

    # The key is not needed after the last archive.
    _RESTORE_IDENTITIES=""

    if [ "$has_configdir" -eq 1 ]; then
        py_cli names-restore-merge \
            || warn "Names held by uninstalled add-ons are merged at the next start."
    fi
    # The register is back at the restore point: the next realm sync compares the add-on
    # names (lib/restore_compare.py).
    if [ "$has_configdir" -eq 1 ]; then
        py_cli restore-compare-mark \
            || warn "The next realm sync will not compare the add-on names; see above."
    fi

    local result="ok"
    [ "$failed" -gt 0 ] && result="partial"
    [ "$failed" -eq "${#kinds[@]}" ] && result="failed"
    # shellcheck disable=SC2034  # read by `addon rollback --restore-data` (addon.sh)
    RESTORE_RESULT="$result"

    local op="restore"
    [ -n "$only" ] && op="restore-scoped"
    local details="artifacts=$(( ${#kinds[@]} - failed ))/${#kinds[@]}"

    # Any restore, scoped or not, may bring back Keycloak's sessions or a holder's
    # delegations; once something was written, the step is pending until it succeeds
    # (BE-17). The marker makes every later `start` run it before the first module, and
    # the EXIT trap logs and names it should this command stop before it is done.
    local post_restore="skipped"
    POST_RESTORE_STATUS=""
    if [ "$result" != "failed" ]; then
        if ! _post_restore_mark "$since"; then
            _backup_log "$backup_dir" "$op" "$restore_id" "$result" "$details" \
                "post_restore=failed"
            error "Could not record the pending post-restore step in $CONFIG_DIR; the stack"
            error "was not started again."
            _post_restore_hint "$since"
            exit 3
        fi
        post_restore="pending"
        # The target may be an older copy (one kept outside the house): what only the
        # mirror holds goes to it first, so every module applies the union (RE-86).
        if ! _erasure_mirror_union "$backup_dir" 1; then
            _backup_log "$backup_dir" "$op" "$restore_id" "$result" "$details" \
                "post_restore=pending erasure_mirror=failed"
            error "The erasure journal mirror could not be merged into the backup target; the"
            error "stack was not started again. Mount the mirror, then run the restore again."
            exit 3
        fi
        if [ "$MIRROR_ADDED" -gt 0 ]; then
            _memory_restart_for_journal
        fi
        # The erasure journal of every add-on of this restore, and the holders' own step,
        # before that add-on starts (lib/module_actions.py); _addon_compose_up runs them.
        local -a mark_flags=(--trigger="$RESTORE_TRIGGER" --restore-point="$restore_id")
        [ -n "$only" ] && mark_flags+=(--addons="$sel_addons" \
            --restored-volumes="$restored_volumes")
        local marked="" name actions kind
        if ! marked="$(py_cli module-actions-mark ${mark_flags[@]+"${mark_flags[@]}"})"; then
            _backup_log "$backup_dir" "$op" "$restore_id" "$result" "$details" \
                "post_restore=pending module_actions=failed"
            error "Could not record the erasure journals due before the add-ons start; the"
            error "stack was not started again. Fix the reason above, then run the restore again."
            exit 3
        fi
        _RESTORE_MARKED=0
        local core_marked=0
        while IFS=$'\t' read -r name actions kind; do
            [ -n "$name" ] || continue
            _RESTORE_MARKED=1
            [ "${kind%$'\r'}" != "core module" ] || core_marked=1
            info "  ${kind%$'\r'} $name: $actions due before it starts"
        done <<< "$marked"
        # With --no-restart nothing else would stop a core module that still runs on the
        # data just replaced.
        if [ "$core_marked" -eq 1 ] && ! _core_journal_stop_due && [ "$no_restart" -eq 1 ]; then
            core_running=1
        fi
        py_cli state-epoch-confirm --backup-dir="$backup_dir" --by=restore > /dev/null \
            || warn "The generation of the erasure journal was not confirmed; doctor state_epoch warns."
        # Before anything starts, and only when every archive was written: what the point
        # already holds must not lock its persons out.
        _STARTGATE_STATE_KEPT=1
        if [ -z "$only" ]; then
            local seed=0
            [ "$result" = "ok" ] && seed=1
            _restore_seed_startgate "$backup_dir" "$restore_id" "$seed"
        fi
        if [ "$keycloak_restored" -eq 1 ] \
                && ! _restore_rewind_startgate "$backup_dir" "$restore_id" "$no_restart"; then
            _backup_log "$backup_dir" "$op" "$restore_id" "$result" "$details" \
                "post_restore=pending startgate=failed"
            exit 3
        fi
        _restore_open "$backup_dir" "$op" "$restore_id" "$result" "$details" "$since" "$started"
    fi

    # cmd_start and the scoped restart run the pending step themselves: Keycloak alone
    # first, then the step, and no module before it succeeded. They are called plainly so
    # `set -e` keeps applying inside them; when one fails or exits, the EXIT trap writes
    # the log entry and names the way to finish the step (_restore_close_pending).
    if [ "$no_restart" -eq 0 ]; then
        if [ -n "$only" ]; then
            _restore_restart_scoped "$sel_profiles" "$sel_addons" "$insecure_images"
        else
            _restore_networks_left
            info "Starting the stack again..."
            local -a start_flags=(--addons --config-dir="$CONFIG_DIR")
            [ "$insecure_images" -eq 1 ] && start_flags+=(--insecure-images)
            cmd_start ${start_flags[@]+"${start_flags[@]}"}
        fi
        if [ "$post_restore" = "pending" ]; then
            case "$POST_RESTORE_STATUS" in
                ok) post_restore="ok" ;;
                failed) post_restore="failed" ;;
            esac
        fi
    elif [ "$post_restore" = "pending" ]; then
        # The running Keycloak may answer from its cache over the database replaced
        # underneath it, so the marker stays and the next start runs the step again.
        info "Revoking the sessions and delegations of the restore point (post-restore)..."
        if _post_restore "$since"; then
            post_restore="ok"
        else
            post_restore="failed"
        fi
        warn "--no-restart: Keycloak may still serve the replaced database from its cache;"
        warn "post-restore runs again at the next start, before any module starts."
    fi

    if [ "$post_restore" = "skipped" ]; then
        _backup_log "$backup_dir" "$op" "$restore_id" "$result" \
            "$details duration=$((SECONDS - started))s" "post_restore=skipped"
        _restore_record "$op" "$restore_id" "$result" "$((SECONDS - started))" skipped none \
            "$(( ${#kinds[@]} - failed ))/${#kinds[@]}"
    else
        _restore_close "$post_restore"
    fi
    if [ "$result" != "failed" ]; then
        info "Restore took $((SECONDS - started)) s (from the confirmation to the stack being up)."
    fi
    if [ "$no_restart" -eq 1 ] && [ "${_RESTORE_MARKED:-0}" -eq 1 ]; then
        warn "--no-restart: the add-ons' erasure journals are applied at their next start,"
        warn "before they serve anything."
    fi

    if [ "$post_restore" = "failed" ] || [ "$post_restore" = "pending" ]; then
        error "Restore point $restore_id was written, but post-restore is $post_restore."
        _post_restore_hint "$since"
        exit 3
    fi

    # The modules are up and their journals applied: check that what was deleted since
    # the point is gone (RE-88).
    if [ "$post_restore" = "ok" ] && [ "$no_restart" -eq 0 ]; then
        _restore_probe "$backup_dir" "$restore_id" "$only" "$sel_addons" || exit 3
        # Independent of the journals' own replay: are erased accounts or add-on data
        # back (lib/erasure_verify.py)? Findings hold the start gate closed.
        _erasure_verify_after "${RESTORE_TRIGGER:-restore}" "$restore_id"
    elif [ "$result" != "failed" ]; then
        warn "The erasure probe did not run: the modules were not started again."
    fi

    if [ "$core_running" -eq 1 ]; then
        error "A core module may still run on the restored data with its erasure journal not"
        error "applied (see above): stop it, then run 'papaia-ctl start'."
        exit 3
    fi

    [ "$result" = "failed" ] || _restore_audit_hint

    if [ -n "${_ERASURE_PROBLEM:-}" ] && [ "$result" != "failed" ]; then
        [ "$result" = "ok" ] || warn "restore completed with errors: $restore_id ($failed of ${#kinds[@]} artifacts failed)"
        warn "Restore point $restore_id is written, but $_ERASURE_PROBLEM. Follow the steps above; 'papaia-ctl person verify-erasures' says when it is in order."
        # A rollback has steps to do after this one and ends with the failure itself.
        [ "${RESTORE_TRIGGER:-restore}" = "restore" ] || return 0
        exit 3
    fi

    case "$result" in
        ok)      success "restore complete: $restore_id (${#kinds[@]} artifacts)" ;;
        partial) warn "restore completed with errors: $restore_id ($failed of ${#kinds[@]} artifacts failed)" ;;
        failed)  error "restore failed: $restore_id (no artifact could be restored)"; exit 3 ;;
    esac
}

# ─────────────────────────────────────────────────────────────────────────
# erasure-journal accept-loss
# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl erasure-journal accept-loss --module=NAME --confirm: an add-on's erasure
# journal is gone (journal_missing) and neither the mirror nor the module's local copy has
# it. Records the decision and lets the add-on start with an empty journal (docs/lifecycle.md).
# Without --confirm it only says what the loss means and lists the person erasures to re-run.
cmd_erasure_journal() {
    local sub="${1:-}"
    shift || true
    local config_dir="$DEFAULT_CONFIG_DIR" module="" confirm=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --module=*) module="${1#*=}" ;;
            --confirm) confirm=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for erasure-journal $sub: $1"; exit 2 ;;
        esac
        shift
    done
    case "$sub" in
        accept-loss) ;;
        *) error "Unknown 'erasure-journal' subcommand: '${sub:-<none>}'. Valid: accept-loss."; exit 2 ;;
    esac
    if [ -z "$module" ]; then
        error "Usage: papaia-ctl erasure-journal accept-loss --module=NAME --confirm"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local -a flags=(--module="$module")
    [ "$confirm" -eq 1 ] && flags+=(--confirm)
    py_cli erasure-journal-accept-loss ${flags[@]+"${flags[@]}"}
}

# ─────────────────────────────────────────────────────────────────────────
# post-restore
# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl post-restore [--since=EPOCH]: the realm's "not before" past every token of
# the restore point, and the consents of the holders of delegations (flow-engine,
# assist-gate, papaia-messenger-gate) that predate EPOCH removed (lib/post_restore.py). `restore` runs it; on its own it finishes a restore whose
# step failed. A second run with the same --since changes nothing.
cmd_post_restore() {
    local config_dir="$DEFAULT_CONFIG_DIR" since=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --since=*)
                since="${1#*=}"
                if ! [[ "$since" =~ ^[1-9][0-9]{0,9}$ ]]; then
                    error "--since must be a Unix time in seconds, as restore prints it."
                    exit 2
                fi
                ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for post-restore: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "post-restore is not available in a distributed installation yet."
        exit 2
    fi
    local pending="" rc=0
    pending="$(_post_restore_pending)" || pending="none"
    _post_restore "$since" || rc=$?
    # A run from an earlier second than the restore recorded leaves its marker alone.
    if [ "$rc" -eq 0 ] && [ "$pending" != "none" ]; then
        if [ -z "$since" ] || [ -z "$pending" ] || [ "$since" -ge "$pending" ]; then
            _post_restore_clear
        fi
    fi
    return "$rc"
}

# ─────────────────────────────────────────────────────────────────────────
# the erasure journal mirror
# ─────────────────────────────────────────────────────────────────────────
# Before a module applies its journal (restore, recover-snapshot): the entries only the
# mirror holds go to the target first, so the replay reads the union (lib/erasure_mirror.py,
# RE-86). $1 backup dir, $2 1 to print the handbook sentence when no mirror is set.
# Sets MIRROR_ADDED; returns non-zero when a place cannot be read or written.
MIRROR_ADDED=0
_erasure_mirror_union() {
    local backup_dir="$1" sentence="${2:-0}" out="" rc=0 kind module count
    MIRROR_ADDED=0
    _workplace_stop_for_union "$backup_dir" || return 1
    out="$(py_cli erasure-mirror union --backup-dir="$backup_dir" | tr -d '\r')" || rc=$?
    _workplace_start_after_union
    [ "$rc" -eq 0 ] || return "$rc"
    while IFS=$'\t' read -r kind module count; do
        case "$kind" in
            NONE)
                # The handbook sentence (BE-16) comes as the second field.
                if [ "$sentence" -eq 1 ]; then
                    warn "No mirror of the erasure journal is set ('papaia-ctl backup mirror'):"
                    warn "$module"
                fi
                return 0
                ;;
            ADDED)
                MIRROR_ADDED=$((MIRROR_ADDED + count))
                info "  erasure journal $module: $count entr(ies) taken from the mirror"
                ;;
        esac
    done <<< "$out"
    info "mirror: $MIRROR_ADDED entr(ies) the backup target lacked"
}

# The union writes the journal of the workplace without the writer's lock, which is in the
# volume of the service, and may put another file in its place, which a running container
# would not see. Where it is about to, the workplace is stopped first. $1 backup dir.
# Sets WORKPLACE_STOPPED; returns non-zero when it cannot be stopped.
WORKPLACE_STOPPED=0
_workplace_stop_for_union() {
    WORKPLACE_STOPPED=0
    [ -f "$CONFIG_DIR/overrides/core-erasure-journal.compose.yml" ] || return 0
    local ahead="" running="" project=""
    # A union that cannot be planned writes nothing: it fails below and says why.
    ahead="$(py_cli erasure-mirror union --dry-run --backup-dir="$1" 2>/dev/null | tr -d '\r')" \
        || return 0
    grep -q "^ADDED"$'\t'"papaia-work"$'\t' <<< "$ahead" || return 0
    # Asked of Docker by its labels, not through Compose: after the loss of the host the
    # checkout has no env file yet, without which Compose does nothing, and nothing runs.
    project="$(_env_file_value "$CONFIG_DIR/.env" COMPOSE_PROJECT_NAME)"
    if ! running="$(docker ps -q --filter "label=com.docker.compose.project=${project:-papaia}" \
            --filter "label=com.docker.compose.service=papaia-work-bff")"; then
        error "Whether the workplace runs cannot be told; the mirror was not merged."
        return 1
    fi
    [ -n "$running" ] || return 0
    info "Stopping the workplace while its erasure journal is merged with the mirror..."
    _core_compose_args 0
    # Set before the stop: a failed one may have stopped one of the two services.
    WORKPLACE_STOPPED=1
    if ! docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} stop papaia-work-bff work-web; then
        _workplace_start_after_union
        error "The workplace could not be stopped; the mirror was not merged."
        return 1
    fi
}

# Starts what _workplace_stop_for_union stopped, unless only `start` may (a step is due).
_workplace_start_after_union() {
    [ "$WORKPLACE_STOPPED" -eq 1 ] || return 0
    WORKPLACE_STOPPED=0
    local -a services=(papaia-work-bff work-web)
    _core_journal_leave_blocked
    [ "${#services[@]}" -gt 0 ] || return 0
    _core_compose_args 0
    docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} start ${services[@]+"${services[@]}"} \
        || warn "The workplace was not started again; run 'papaia-ctl start'."
}

# papaia-memory mounts its journal as one file and applies it when that file changed. The
# union may have put another file in its place, and its database may be back from the
# snapshot: stopped, so that the start mounts the file of now and applies it before it
# serves. Nothing to do without its journal.
_memory_stop_for_journal() {
    [ -f "$CONFIG_DIR/overrides/docker-compose.memory-erasure-journal.override.yml" ] || return 0
    _core_compose_args 0
    info "Stopping papaia-memory until its erasure journal is applied again..."
    docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} stop papaia-memory
}

# After the union under a memory that runs on, as with a restore that leaves it out: it
# keeps the file it mounted, so it is restarted to mount the one that is there now.
_memory_restart_for_journal() {
    [ -f "$CONFIG_DIR/overrides/docker-compose.memory-erasure-journal.override.yml" ] || return 0
    _core_compose_args 0
    [ -n "$(docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} ps -q --status running papaia-memory)" ] \
        || return 0
    info "Restarting papaia-memory: its erasure journal was merged with the mirror."
    docker compose ${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"} restart papaia-memory \
        || warn "papaia-memory was not restarted; restart it, or new erasures may wait."
}

# After a backup: what the target holds goes to the mirror, then the mirror's retention run.
# A mirror that cannot be written is reported and makes the backup partial. $1 backup dir.
_erasure_mirror_sync() {
    local backup_dir="$1" out="" rc=0 kind module count
    out="$(py_cli erasure-mirror sync --backup-dir="$backup_dir" | tr -d '\r')" || rc=$?
    if [ "$rc" -ne 0 ]; then
        warn "The erasure journal was not copied to its mirror (see above)."
        _backup_log "$backup_dir" mirror - failed "erasure_mirror=failed"
        return 1
    fi
    while IFS=$'\t' read -r kind module count; do
        case "$kind" in
            COPIED) info "  erasure journal $module: $count entr(ies) copied to the mirror" ;;
            REMOVED) info "  erasure journal $module: $count old entr(ies) removed from the mirror" ;;
        esac
    done <<< "$out"
    case "$out" in
        NONE*) ;;
        *) _backup_log "$backup_dir" mirror - ok "erasure_mirror=ok" ;;
    esac
    return 0
}

# ─────────────────────────────────────────────────────────────────────────
# recover-snapshot
# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl recover-snapshot [--insecure-images] [--config-dir=PATH]: after a VM or volume
# snapshot came back without `restore` (lib/recover_snapshot.py, BE-16a Nr. 4): the
# mirror's entries to the target, the rollback keys of the snapshot deleted, the core
# post-restore (realm-wide "not before") and every add-on's `erasure-replay` and
# `post-restore` before it comes up again, then doctor. No operator key.
_RECOVER_OPEN=0
_RECOVER_KEYS=0
_RECOVER_BACKUP_DIR=""
_RECOVER_ID=""
_RECOVER_STARTED=0

_recover_record() {
    local result="$1"
    py_cli recover-snapshot-record --result="$result" --rollback-keys="$_RECOVER_KEYS" \
        --mirror-added="$MIRROR_ADDED" --duration="$((SECONDS - _RECOVER_STARTED))" \
        | tr -d '\r'
}

# The EXIT trap while the stack restarts: a step that failed or stopped the command is
# recorded as such, and the way to finish it is named.
_recover_close_failed() {
    [ "$_RECOVER_OPEN" -eq 1 ] || return 0
    _RECOVER_OPEN=0
    _recover_record failed > /dev/null || true
    _backup_log "$_RECOVER_BACKUP_DIR" recover "$_RECOVER_ID" failed \
        "duration=$((SECONDS - _RECOVER_STARTED))s"
    error "recover-snapshot did not finish: an add-on whose erasure journal is not applied"
    error "stays down. Fix the reason above, then run 'papaia-ctl recover-snapshot' again."
}

cmd_recover_snapshot() {
    local config_dir="$DEFAULT_CONFIG_DIR" insecure_images=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --insecure-images) insecure_images=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for recover-snapshot: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "recover-snapshot is not available in a distributed installation yet."
        exit 2
    fi
    if [ -z "${PAPAIA_CORRELATION_ID:-}" ]; then
        PAPAIA_CORRELATION_ID="$(py_cli new-correlation-id | tr -d '\r')" || exit 3
    fi
    export PAPAIA_CORRELATION_ID
    _RECOVER_STARTED=$SECONDS
    local since
    since="$(date +%s)"
    _RECOVER_ID="snapshot-$since"
    local backup_dir
    backup_dir="$(_resolve_backup_dir "")" || exit 3
    _RECOVER_BACKUP_DIR="$backup_dir"
    if [ "$(py_cli erasure-journal-kept | tr -d '\r')" = "no" ]; then
        error "This installation keeps no erasure journal at the backup target (the lifecycle"
        error "profile is off), so recover-snapshot has nothing to apply. Nothing was changed."
        error "Repeat the deletions since the snapshot by hand (docs/lifecycle.md)."
        exit 3
    fi
    if [ ! -d "$backup_dir/erasure-journal" ] || [ -L "$backup_dir/erasure-journal" ]; then
        error "The erasure journal $backup_dir/erasure-journal is not reachable: mount the"
        error "backup target and run 'papaia-ctl recover-snapshot' again. Nothing was changed."
        exit 3
    fi
    info "recover-snapshot: applying the erasure journal after a returned snapshot"
    info "(correlation id $PAPAIA_CORRELATION_ID)."

    if ! _erasure_mirror_union "$backup_dir" 0; then
        error "The erasure journal mirror could not be merged into the backup target; nothing"
        error "else was changed. Mount the mirror (or remove it with 'papaia-ctl backup mirror"
        error "--erasure-mirror=none') and run again."
        exit 3
    fi

    local keys=""
    if ! keys="$(py_cli rollback-key purge --reason=recover-snapshot | tr -d '\r')"; then
        error "The rollback keys from the snapshot could not be deleted (see above)."
        exit 3
    fi
    _RECOVER_KEYS="${keys:-0}"
    if [ "$_RECOVER_KEYS" -gt 0 ]; then
        info "  $_RECOVER_KEYS rollback key(s) from the snapshot deleted; a way back now needs"
        info "  the operator key ('papaia-ctl rollback --identity=FILE|-')."
    fi

    _RECOVER_OPEN=1
    trap _recover_close_failed EXIT
    if ! _post_restore_mark "$since"; then
        error "Could not record the pending post-restore step in $CONFIG_DIR."
        exit 3
    fi
    local marked="" name actions kind
    if ! marked="$(py_cli module-actions-mark --trigger=recover-snapshot \
            --restore-point="$_RECOVER_ID")"; then
        error "Could not record the erasure journals due before the add-ons start."
        exit 3
    fi
    while IFS=$'\t' read -r name actions kind; do
        [ -n "$name" ] || continue
        info "  ${kind%$'\r'} $name: $actions due before it starts"
    done <<< "$marked"

    # No add-on serves on while its journal is still due: stopped first, started by `start`,
    # which runs the core step before the first add-on and each add-on's steps before it.
    info "Stopping the add-ons until their erasure journal is applied again..."
    _addon_compose_all stop
    if grep -q 'core module' <<< "$marked"; then
        _core_journal_stop_due || true  # `start` stops it again, or fails
    fi
    if ! _memory_stop_for_journal; then
        error "papaia-memory could not be stopped (see above)."
        exit 3
    fi
    local -a start_flags=(--addons --config-dir="$CONFIG_DIR")
    [ "$insecure_images" -eq 1 ] && start_flags+=(--insecure-images)
    cmd_start ${start_flags[@]+"${start_flags[@]}"}
    if [ -f "$CONFIG_DIR/post-restore.pending" ] \
        || [ "$(py_cli module-actions-state --marked | tr -d '\r')" != "ok" ]; then
        error "A step is still due after the start (see above)."
        exit 3
    fi
    _RECOVER_OPEN=0
    trap - EXIT

    local lines line
    lines="$(_recover_record ok)" || warn "The audit row of recover-snapshot was not written."
    while IFS= read -r line; do
        [ -n "$line" ] && info "  $line"
    done <<< "$lines"
    py_cli state-epoch-confirm --by=recover-snapshot > /dev/null \
        || warn "The generation of the erasure journal was not confirmed; doctor state_epoch warns."
    _backup_log "$backup_dir" recover "$_RECOVER_ID" ok \
        "duration=$((SECONDS - _RECOVER_STARTED))s rollback_keys=$_RECOVER_KEYS mirror=$MIRROR_ADDED"
    # The time of a snapshot is not known: deletions are compared over the whole journal.
    _erasure_verify_after recover-snapshot ""

    info "Running doctor..."
    local doctor_rc=0
    cmd_doctor --config-dir="$CONFIG_DIR" || doctor_rc=$?
    if [ "$doctor_rc" -ne 0 ]; then
        error "recover-snapshot ran, but doctor still reports a failure (see above)."
        exit "$doctor_rc"
    fi
    # Doctor cannot know of a check that did not finish.
    if [ -n "${_ERASURE_PROBLEM:-}" ]; then
        error "recover-snapshot ran, but $_ERASURE_PROBLEM (see above);"
        error "run 'papaia-ctl person verify-erasures'."
        exit 3
    fi
    if [ "$(py_cli erasure-not-applied | tr -d '\r')" != "0" ]; then
        warn "recover-snapshot complete, but deletions may be back (see the warnings above)."
        return 0
    fi
    success "recover-snapshot complete: the erasure journal is applied in every add-on."
}

# The erasure probe after a restore (lib/host_restore.py). $1 backup dir, $2 restore point,
# $3 the selection of a scoped restore, $4 its add-ons. Returns 1 when it fails.
_restore_probe() {
    local backup_dir="$1" restore_id="$2" only="$3" addons="$4"
    local -a flags=(--backup-dir="$backup_dir" --restore-point="$restore_id")
    [ -n "$only" ] && flags+=(--addons="$addons")
    local out rc=0
    out="$(py_cli erasure-probe ${flags[@]+"${flags[@]}"} | tr -d '\r')" || rc=$?
    local kind module state count reason total=0 unproven=0
    while IFS=$'\t' read -r kind module state count reason; do
        [ "$kind" = PROBE ] || continue
        total=$((total + 1))
        if [ "$state" = open ]; then
            unproven=$((unproven + 1))
            warn "erasure probe: $module: deletions since $restore_id may be back (see the warning above)"
            continue
        fi
        info "erasure probe: $module $state ($count journaled since the point): $reason"
    done <<< "$out"
    case "$rc" in
        0)
            if [ "$unproven" -gt 0 ]; then
                _backup_log "$backup_dir" probe "$restore_id" ok "modules=$total erasure_probe=open"
                warn "erasure probe: $unproven add-on(s) may hold data deleted since $restore_id;"
                warn "'papaia-ctl doctor' names them until you confirm (docs/lifecycle.md)."
                return 0
            fi
            _backup_log "$backup_dir" probe "$restore_id" ok "modules=$total erasure_probe=pass"
            if [ "$total" -eq 0 ]; then
                info "erasure probe: no erasure journal at the backup target to compare with"
                return 0
            fi
            success "erasure probe passed: nothing deleted since $restore_id came back"
            return 0
            ;;
        1)
            _backup_log "$backup_dir" probe "$restore_id" failed "modules=$total erasure_probe=fail"
            error "erasure probe failed: data deleted since restore point $restore_id may be"
            error "back. The modules marked 'fail' above did not apply their erasure journal;"
            error "fix the reason, then run 'papaia-ctl restore' again."
            return 1
            ;;
        *)
            _backup_log "$backup_dir" probe "$restore_id" failed "erasure_probe=error"
            error "erasure probe could not run (see above); treat the restore as not verified."
            return 1
            ;;
    esac
}

# The open restore entry of backup.log: written by _restore_close, or by the EXIT trap
# (_restore_close_pending) when the command stops first.
_RESTORE_OPEN_ID=""
_RESTORE_OPEN=()
_RESTORE_MARKED=0
_RESTORE_ENCRYPTED=0
_RESTORE_IDENTITIES=""

# The audit row of the restore with its duration (the measured RTO). A failure to write
# it is reported; the restore itself is done by then.
# $1 op, $2 id, $3 result, $4 seconds, $5 post-restore, $6 module actions, $7 artifacts
_restore_record() {
    local -a flags=(--operation="$1" --restore-point="$2" --result="$3" --duration="$4"
        --post-restore="$5" --module-actions="$6" --artifacts="$7")
    [ "${_RESTORE_ENCRYPTED:-0}" -eq 1 ] && flags+=(--encrypted)
    py_cli restore-record ${flags[@]+"${flags[@]}"} \
        || warn "The audit row of restore $2 could not be written."
}

# $1 = backup dir, $2 = op, $3 = id, $4 = result, $5 = details, $6 = since, $7 = start
_restore_open() {
    _RESTORE_OPEN=("$@")
    _RESTORE_OPEN_ID="$3"
}

# $1 = the post-restore field. Logs the open entry once.
_restore_close() {
    [ -n "$_RESTORE_OPEN_ID" ] || return 0
    _RESTORE_OPEN_ID=""
    local -a marked=()
    [ "${_RESTORE_MARKED:-0}" -eq 1 ] && marked+=(--marked)
    local actions_state
    actions_state="$(py_cli module-actions-state ${marked[@]+"${marked[@]}"})" \
        || actions_state="pending"
    local seconds=$((SECONDS - ${_RESTORE_OPEN[6]}))
    _backup_log "${_RESTORE_OPEN[0]}" "${_RESTORE_OPEN[1]}" "${_RESTORE_OPEN[2]}" \
        "${_RESTORE_OPEN[3]}" \
        "${_RESTORE_OPEN[4]} duration=${seconds}s" \
        "post_restore=$1 module_actions=${actions_state:-pending}"
    _restore_record "${_RESTORE_OPEN[1]}" "${_RESTORE_OPEN[2]}" "${_RESTORE_OPEN[3]}" \
        "$seconds" "$1" "${actions_state:-pending}" "${_RESTORE_OPEN[4]#artifacts=}"
}

# The restart failed or exited: the step ran (ok), failed, or was never reached (pending).
_restore_close_pending() {
    [ -n "$_RESTORE_OPEN_ID" ] || return 0
    local state="pending" id="$_RESTORE_OPEN_ID"
    case "$POST_RESTORE_STATUS" in
        ok|failed) state="$POST_RESTORE_STATUS" ;;
    esac
    # Everything was written, but the command ends with a failure: not `ok` in the log.
    [ "${_RESTORE_OPEN[3]}" != ok ] || _RESTORE_OPEN[3]=partial
    _restore_close "$state"
    if [ "$state" = "ok" ]; then
        error "Restore point $id was written and post-restore ran, but the stack did not"
        error "start again. Fix the cause and run 'papaia-ctl start'."
        return 0
    fi
    error "Restore point $id was written, but the command stopped before post-restore was"
    error "done (post-restore is $state)."
    _post_restore_hint "${_RESTORE_OPEN[5]}"
}

# Tear the stack down before restoring. $1 = 1 to drop named volumes as well.
#
# Containers are REMOVED, never merely stopped. Most core services bind-mount
# individual *files* out of $PAPAIA_CONFIG_DIR (searxng/settings.yml,
# keycloak.conf, librechat.yaml, the litellm and prometheus configs, ...). A
# stopped container keeps the mount source it was created with, pinned to the
# inode behind it -- and under Docker Desktop to a bind-mount proxy path
# derived from it. Restoring the config directory replaces every one of those
# files, so starting such a container again fails in the daemon with
# "error mounting ... no such file or directory". Recreating the container
# makes Docker resolve the bind sources afresh, which is the only way the
# restored files are picked up.
# restore, narrowed so that it cannot replace the configuration directory.
#
# A caller that runs inside the stack -- papaia-manager is a service of the very
# compose project a restore tears down -- can only survive an operation that
# provably leaves $PAPAIA_CONFIG_DIR and the manager profile alone. `restore`
# with the right flags does that too, but only by argument: one missing flag or
# one empty variable and it is a whole-stack restore again. This entry point
# makes the property structural instead, so the caller's allowlist can name a
# verb rather than trust a flag combination.
#
# Everything else is cmd_restore. --only is mandatory, --restart-clean is
# rejected outright rather than silently dropped.
cmd_restore_scoped() {
    local arg only=""
    for arg in "$@"; do
        case "$arg" in
            --only=*) only="${arg#*=}" ;;
            --restart-clean)
                error "restore-scoped does not accept --restart-clean."
                exit 2
                ;;
        esac
    done
    if [ -z "$only" ]; then
        error "restore-scoped requires --only=SELECTOR[,SELECTOR]."
        error "Use 'papaia-ctl restore' to restore a point as a whole."
        exit 2
    fi
    cmd_restore "$@"
}

# Comma-separated list to one item per line. Empty input yields no lines.
#
# The trailing newline is load-bearing: `read` returns non-zero on a final line
# without one, so a `while read` loop silently drops the last item -- which here
# would mean the last add-on of a selection never being brought down.
_split_list() {
    [ -n "$1" ] || return 0
    printf '%s\n' "$1" | tr ',' '\n'
}

# Comma-separated list membership. $1 = list, $2 = needle.
_list_contains() {
    local needle="$2" item
    while IFS= read -r item; do
        [ "$item" = "$needle" ] && return 0
    done < <(_split_list "$1")
    return 1
}

# One machine-readable progress line per step, for a caller rendering per-item
# state. Deliberately not the info/warn prose above it: that text is written for
# an operator reading a terminal and is expected to be reworded, so parsing it
# would make every copy edit a breaking change.
# $1 = phase (teardown|artifact|restart), $2 = subject, $3 = state
_restore_step() {
    printf 'RESTORE-STEP\t%s\t%s\t%s\n' "$1" "$2" "$3"
}

# Tear down only what a selection touches. $1 = comma-separated core profiles,
# $2 = comma-separated addon names. Either may be empty.
#
# Same removal rationale as _restore_teardown, and the same ordering as
# cmd_start: add-ons first, because their compose projects are independent and
# a core `down` scoped by profile must not race them.
_restore_teardown_scoped() {
    local profiles="$1" addons="$2"
    local env_file="$REPO_ROOT/src/.env"
    local addon_name addon_path

    # Resolve before stopping anything. A profile subset that disables a hard
    # depends_on target makes compose fall back to project-name-only mode, where
    # a scoped down silently becomes a whole-stack down -- exactly what this
    # guard exists for. Failing here costs nothing; failing after the add-ons
    # are down leaves half a stack.
    if [ -n "$profiles" ]; then
        _require_profiles_resolve "$profiles" "$env_file" -f "$COMPOSE_FILE"
    fi

    while IFS= read -r addon_name; do
        [ -z "$addon_name" ] && continue
        _restore_step teardown "addon:$addon_name" begin
        addon_path="$(_addon_path "$addon_name" 2>/dev/null || true)"
        if [ -z "$addon_path" ] || [ ! -f "$addon_path/docker-compose.yml" ]; then
            warn "  addon $addon_name is no longer installed; skipping its teardown"
            _restore_step teardown "addon:$addon_name" missing
            continue
        fi
        info "  addon $addon_name: docker compose down"
        # Through _addon_compose, as `addon stop --clean-up` does: the project
        # name, the root and add-on env files and the override files must match
        # what `up` used, or a network named after ${PAPAIA_PROJECT} resolves
        # to its fallback here and the real one stays behind.
        _addon_compose down "$addon_name" "$addon_path"
        _restore_step teardown "addon:$addon_name" ok
    done < <(_split_list "$addons")

    if [ -n "$profiles" ]; then
        info "Stopping and removing containers in profiles: $profiles"
        _restore_step teardown "$profiles" begin
        # The project network still carries endpoints from the profiles that
        # stay up, so compose reports it cannot be removed. That is expected and
        # is a warning, not a failure -- but the script runs under `set -e`, so
        # the status is captured and the outcome is asserted below instead.
        local status=0
        COMPOSE_PROFILES="$profiles" docker compose -f "$COMPOSE_FILE" \
            --env-file "$env_file" down || status=$?
        if [ "$status" -ne 0 ]; then
            warn "  compose down reported status $status (usually the shared network still in use)"
        fi
        _restore_step teardown "$profiles" ok
    fi
}

# Bring back only what the selection took down. $1 = profiles, $2 = addon names,
# $3 = 1 for --insecure-images (the image checks of this restore only).
#
# Add-ons come up before the core on purpose: cmd_start only includes an
# override from $CONFIG_DIR/overrides/ when its external network already
# exists, and otherwise drops it with a warning. A still-down add-on would
# therefore lose its core-side integration until the next full start.
# cmd_start --addons orders it the same way.
_restore_restart_scoped() {
    local profiles="$1" addons="$2" insecure_images="${3:-0}"
    local addon_name addon_path
    local -a restarted=()

    # Before the first add-on: Keycloak, then the pending post-restore step (BE-17).
    _post_restore_before_modules "$insecure_images" || return $?

    while IFS= read -r addon_name; do
        [ -z "$addon_name" ] && continue
        addon_path="$(_addon_path "$addon_name" 2>/dev/null || true)"
        if [ -z "$addon_path" ] || [ ! -f "$addon_path/docker-compose.yml" ]; then
            _restore_step restart "addon:$addon_name" missing
            continue
        fi
        # What was confirmed is what starts (ADR 0049), here as with `addon start`.
        if ! py_cli addon-names-check --name="$addon_name"; then
            _restore_step restart "addon:$addon_name" failed
            continue
        fi
        _verify_addon_images restore "$insecure_images" "$addon_name" "$addon_path"
        # The key folders of its service accounts, as before `addon start`: the version
        # that starts may mount one the realm sync removed (`addon rollback --restore-data`).
        if ! py_cli addon-account-folders --name="$addon_name"; then
            _restore_step restart "addon:$addon_name" failed
            continue
        fi
        info "Starting addon $addon_name from $addon_path"
        _addon_compose_up "$addon_name" "$addon_path"
        _restore_step restart "addon:$addon_name" ok
        restarted+=("$addon_name")
    done < <(_split_list "$addons")
    # One of them may have come up before the one whose network it joins.
    _addon_join_late_networks ${restarted[@]+"${restarted[@]}"}

    if [ -n "$profiles" ]; then
        info "Starting core profiles again: $profiles"
        _restore_step restart "$profiles" begin
        # No --addons: they were handled above, and starting the ones outside
        # the selection would turn a scoped restore into a stack-wide operation.
        local -a start_flags=(--profiles="$profiles" --config-dir="$CONFIG_DIR")
        [ "$insecure_images" -eq 1 ] && start_flags+=(--insecure-images)
        cmd_start ${start_flags[@]+"${start_flags[@]}"}
        _restore_step restart "$profiles" ok
    fi
}

_restore_teardown() {
    local with_volumes="$1"
    local env_file="$REPO_ROOT/src/.env"
    local -a extra=()
    if [ "$with_volumes" -eq 1 ]; then
        extra+=(-v)
        info "Stopping and removing containers and named volumes (core + addons)..."
    else
        info "Stopping and removing containers (core + addons)..."
    fi
    _RESTORE_KEPT_VOLUMES=""
    if [ -f "$CONFIG_DIR/deployment.yaml" ]; then
        if [ "$with_volumes" -eq 1 ]; then
            _restore_teardown_addons_clean
        else
            _addon_compose_all down
        fi
    fi
    # With the override of agentgateway, as `stop` does (_core_stop_files in lifecycle.sh):
    # the processor of the memory is in an active profile there alone.
    local -a files=(-f "$COMPOSE_FILE")
    local gateway="$CONFIG_DIR/overrides/agentgateway.compose.yml"
    [ ! -f "$gateway" ] || files+=(-f "$gateway")
    docker compose ${files[@]+"${files[@]}"} --env-file "$env_file" down ${extra[@]+"${extra[@]}"}
}

# An add-on installed after the restore point was taken is not installed once the point is
# back, but its network may still be there: its `down` came before the one of the core, whose
# containers were attached to it. With PAPAIA_SUBNET_POOL the start then takes the network for
# one of another stack and refuses, so it goes while the add-on is still known. Only a network
# nothing uses goes: `network rm` would take one that only stopped containers are attached to,
# and they would not start again. $1 = the lines of `restore-unheld`.
_RESTORE_NETWORKS_LEFT=()
_restore_drop_networks() {
    local name project rows id net members holders
    _RESTORE_NETWORKS_LEFT=()
    while IFS=$'\t' read -r name project; do
        [ -n "$project" ] || continue
        if ! rows="$(_project_listing network "$project")" \
                || ! members="$(_project_listing container "$project" | cut -f2)"; then
            _RESTORE_NETWORKS_LEFT+=("Docker did not list the networks and containers of add-on $name; see: docker network ls --filter label=com.docker.compose.project=$project")
            continue
        fi
        while IFS=$'\t' read -r id net; do
            [ -n "$id" ] || continue
            # A project that still has containers may be somebody else's by now.
            if ! holders="$({ [ -z "$members" ] || printf '%s\n' "$members"
                    docker ps --all --filter "network=$id" --format '{{.Names}}' < /dev/null
                } | tr -d '\r' | sort -u | paste -sd ' ' -)"; then
                holders="containers Docker did not list"
            fi
            if [ -z "$holders" ]; then
                _remove_networks "$project" "$id"$'\t'"$net"
                [ -n "$_NETWORKS_LEFT" ] || continue
                holders="${_NETWORKS_LEFT#*$'\t'}"
                holders="${holders%$'\n'}"
            fi
            _RESTORE_NETWORKS_LEFT+=("$net of add-on $name${holders:+, used by $holders}: remove these containers or take them off it (docker network disconnect $net <container>), then: docker network rm $net")
        done <<< "$rows"
    done <<< "$1"
    _restore_networks_left
}

# Said after the teardown and again right before the start, which may refuse over it.
_restore_networks_left() {
    [ "${#_RESTORE_NETWORKS_LEFT[@]}" -gt 0 ] || return 0
    local item
    warn "The restore point does not hold these add-ons, and a network of them stays:"
    for item in ${_RESTORE_NETWORKS_LEFT[@]+"${_RESTORE_NETWORKS_LEFT[@]}"}; do
        warn "  $item"
    done
    warn "With PAPAIA_SUBNET_POOL the start refuses while such a network exists; once it is gone,"
    warn "run 'papaia-ctl start --addons'. No other address range is needed."
}

# The volumes `--restart-clean` left in place as an add-on's own copy of its erasure journal.
_RESTORE_KEPT_VOLUMES=""

# The volume names of the Compose volume $2 of project $1: the name the compose file gives
# it ($3), or, where that is not spelled out, the volumes carrying Compose's labels.
_addon_volume_names() {
    if [ -n "$3" ]; then
        docker volume ls -q --filter "name=$3" | grep -x -- "$3" || true
        return 0
    fi
    docker volume ls -q --filter "label=com.docker.compose.project=$1" \
        --filter "label=com.docker.compose.volume=$2"
}

# `down -v` of every add-on, except for the volume an add-on names as its own copy of its
# erasure journal (lib/erasure_targetless.py): its containers and anonymous volumes go
# first, then its other volumes one by one. Where the named volume cannot be told apart,
# nothing of that add-on is deleted.
_restore_teardown_addons_clean() {
    local addon_name addon_path plan kind key name volume project
    while IFS= read -r addon_name; do
        addon_name="${addon_name%$'\r'}"
        [ -z "$addon_name" ] && continue
        addon_path="$(_addon_path "$addon_name")"
        plan="$(py_cli erasure-volumes --name="$addon_name" --path="$addon_path" \
            < /dev/null)" || plan="ALL"
        plan="${plan//$'\r'/}"
        if [ -z "$plan" ]; then
            info "  addon $addon_name: docker compose down"
            _addon_compose down "$addon_name" "$addon_path" -v < /dev/null
            continue
        fi
        info "  addon $addon_name: docker compose down"
        _addon_compose rm "$addon_name" "$addon_path" --stop --force --volumes < /dev/null \
            || warn "  addon $addon_name: its anonymous volumes were not removed"
        _addon_compose down "$addon_name" "$addon_path" < /dev/null
        if [ "$plan" = "ALL" ]; then
            warn "  addon $addon_name: none of its volumes is deleted; one the restore point holds"
            warn "  is still overwritten by it. Remove the others with 'docker volume rm' if wanted."
            continue
        fi
        project=""
        while IFS=$'\t' read -r kind key name; do
            case "$kind" in
                PROJECT) project="$key" ;;
                KEEP)
                    for volume in $(_addon_volume_names "$project" "$key" "$name"); do
                        _RESTORE_KEPT_VOLUMES="${_RESTORE_KEPT_VOLUMES:+$_RESTORE_KEPT_VOLUMES,}$volume"
                        info "  addon $addon_name: keeping volume $volume, its copy of its erasure journal"
                    done
                    ;;
                DROP)
                    for volume in $(_addon_volume_names "$project" "$key" "$name"); do
                        docker volume rm "$volume" < /dev/null > /dev/null \
                            || warn "  addon $addon_name: volume $volume was not removed"
                    done
                    ;;
            esac
        done <<< "$plan"
    done < <(py_cli active-addons 2>/dev/null)
}

# Whether the volume $1 holds anything. Unreadable counts as holding something.
_volume_has_files() {
    local found
    found="$(_docker_run -v "$1:/volume:ro" "$BACKUP_IMAGE" \
        sh -c 'find /volume -type f -size +0 -print -quit' < /dev/null)" || return 0
    [ -n "$found" ]
}

# Empties /target, except the entry named by $KEEP, and unpacks $ARCHIVE into it without
# that entry; ARCHIVE=- reads the stream from standard input (an encrypted archive opened
# by papaia-ctl). Runs in $BACKUP_IMAGE (busybox sh and tar).
# shellcheck disable=SC2016  # expanded by the container's shell
_RESTORE_UNPACK='src="/backup/$ARCHIVE"; [ "$ARCHIVE" = - ] && src=-
for entry in /target/..?* /target/.[!.]* /target/*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    [ -n "$KEEP" ] && [ "$entry" = "/target/$KEEP" ] && continue
    rm -rf "$entry"
done
if [ -n "$KEEP" ]; then
    tar xzf "$src" -C /target --exclude="./$KEEP" --exclude="./$KEEP/*"
else
    tar xzf "$src" -C /target
fi'
# The same for a named volume, which keeps nothing.
# shellcheck disable=SC2016  # expanded by the container's shell
_RESTORE_VOLUME='src="/backup/$ARCHIVE"; [ "$ARCHIVE" = - ] && src=-
rm -rf /volume/..?* /volume/.[!.]* /volume/* 2>/dev/null
tar xzf "$src" -C /volume'

# A restore that replaced Keycloak's database leaves the start gate's own state where it was,
# counting every deletion since the restore point as applied. The plan to take it back
# (lib/startgate_seed.py) is a file in the configuration directory until it is in the
# service's volume.
_startgate_rewind_marker() {
    printf '%s/startgate-rewind.pending' "$CONFIG_DIR"
}

# The new state under a name of its own first, so the state is replaced in one step. The mark
# of a seeded state goes: the volume holds more than the point of one restore.
_STARTGATE_REWIND_WRITE='rm -f /volume/startgate-seed && tar xf - -C /volume &&
mv -f /volume/startgate-state.json.rewind /volume/startgate-state.json'

# The start gate replays the erasure journal once after this restore and raises its
# generation by one: record that raise as the restore's own, so that `doctor state_epoch`
# warns about a later one only. $1 = the generation of the state it starts from, 0 for none.
_startgate_expect_replay() {
    py_cli state-epoch-confirm --by=restore --replay-of="$1" > /dev/null \
        || warn "The generation of the erasure journal was not confirmed; doctor state_epoch warns."
}

# Write a pending plan into the volume; a service that runs on it is stopped for that moment
# and started again. $1 = 1 to leave a running service alone (--no-restart): the next `start`
# then does it. Non-zero when the state could not be written; the service stays stopped, so
# the edge stays closed.
_startgate_rewind_pending() {
    local keep_running="${1:-0}" marker volume volumes holders state archive out="" rc=0 from
    marker="$(_startgate_rewind_marker)"
    [ -f "$marker" ] || return 0
    volume="$(py_cli startgate-rewind | tr -d '\r' | cut -f2)" || return 1
    [ -n "$volume" ] || return 0
    volumes="$(docker volume ls -q --filter "name=$volume")" || return 1
    if ! grep -qx "$volume" <<< "$volumes"; then
        # Nothing of the service is left: it starts from nothing and replays the whole journal.
        _startgate_expect_replay 0
        rm -f "$marker"
        return 0
    fi
    holders="$(_containers_using_volume "$volume")"
    if [ -n "$holders" ]; then
        if [ "$keep_running" -eq 1 ]; then
            warn "The start gate still counts every deletion since the restore point as applied."
            warn "Run 'papaia-ctl stop', then 'papaia-ctl start': it is set back before anything"
            warn "starts."
            return 0
        fi
        # shellcheck disable=SC2086  # one argument per container id
        docker stop $holders >/dev/null || return 1
    fi
    state="$(mktemp)"
    archive="$(mktemp)"
    _docker_run -v "$volume:/volume:ro" "$BACKUP_IMAGE" \
        sh -c 'if [ -f /volume/startgate-state.json ]; then cat /volume/startgate-state.json; fi' \
        > "$state" || rc=1
    if [ "$rc" -eq 0 ] && [ -s "$state" ]; then
        out="$(py_cli startgate-rewind --state="$state" --output="$archive" | tr -d '\r')" || rc=$?
        if [ "$rc" -eq 0 ]; then
            _docker_run -i -v "$volume:/volume" "$BACKUP_IMAGE" \
                sh -c "$_STARTGATE_REWIND_WRITE" < "$archive" || rc=1
        fi
    fi
    rm -f "$state" "$archive"
    if [ "$rc" -eq 4 ]; then
        # The service cannot read that state either and keeps the edge closed.
        warn "The start gate was not set back; see 'papaia-ctl doctor startgate'."
    elif [ "$rc" -ne 0 ]; then
        error "The start gate could not be set back to the restore point. papaia-lifecycle is"
        error "left stopped, so the platform stays closed; fix the reason above, then run"
        error "'papaia-ctl start'."
        return 1
    else
        rm -f "$marker"
        [ -z "$out" ] || info "Start gate: set back to the restore point; the erasure journal is applied again before the platform opens."
        # An empty state file has no `DONE` line: the service starts from nothing.
        from="$(awk -F'\t' '$1 == "DONE" { print $4 }' <<< "$out")"
        _startgate_expect_replay "${from:-0}"
    fi
    if [ -n "$holders" ]; then
        # shellcheck disable=SC2086  # one argument per container id
        docker start $holders >/dev/null \
            || warn "papaia-lifecycle was not started again; run 'papaia-ctl start'."
    fi
}

# A state the start gate keeps counts what was deleted since the point as applied: take it
# back (lib/startgate_seed.py). A state seeded just now, or none, needs nothing.
# $1 backup dir, $2 restore point, $3 1 for --no-restart
_restore_rewind_startgate() {
    local backup_dir="$1" point="$2" no_restart="$3" out=""
    if [ "${_STARTGATE_STATE_KEPT:-1}" -eq 0 ]; then
        rm -f "$(_startgate_rewind_marker)"
        return 0
    fi
    if ! out="$(py_cli startgate-rewind --plan --backup-dir="$backup_dir" \
            --restore-point="$point" | tr -d '\r')"; then
        error "The start gate could not be set back; the stack was not started again."
        return 1
    fi
    if grep -q '^STRICT' <<< "$out"; then
        warn "The start gate replays the whole erasure journal: accounts whose password or role"
        warn "ever changed may be deactivated, see docs/de/wiederherstellung.md."
    fi
    _startgate_rewind_pending "$no_restart"
}

# The start gate's own state for this restore (lib/startgate_seed.py), written into its
# volume while that is empty: after --restart-clean and after the loss of the host. A volume
# in use keeps its state (_restore_rewind_startgate takes it back). Whatever goes wrong leaves the volume empty, and the gate then
# replays the whole journal. $1 backup dir, $2 restore point, $3 1 to write the state
_restore_seed_startgate() {
    local backup_dir="$1" point="$2" write="$3" volume="" out="" rc=0 archive
    volume="$(py_cli startgate-seed --restore-point="$point" | tr -d '\r' | cut -f2)" || return 0
    [ -n "$volume" ] || return 0
    if docker volume inspect "$volume" >/dev/null 2>&1; then
        # A state an earlier restore wrote and the gate has not replayed yet belongs to the
        # point of that restore only.
        _docker_run -v "$volume:/volume" "$BACKUP_IMAGE" sh -c "$_RESTORE_SEED_UNUSED" \
            >/dev/null 2>&1 || return 0
        if ! docker volume rm "$volume" >/dev/null; then
            error "The volume $volume holds the state another restore prepared and cannot be"
            error "removed; the stack was not started again. Remove it, then run the restore again."
            exit 3
        fi
    fi
    _STARTGATE_STATE_KEPT=0
    # An empty volume: the gate replays, with a prepared state or without one.
    _startgate_expect_replay 0
    [ "$write" -eq 1 ] || return 0
    archive="$(mktemp)"
    _BACKUP_TMPFILES+=("$archive")
    out="$(py_cli startgate-seed --backup-dir="$backup_dir" --restore-point="$point" \
        --output="$archive" | tr -d '\r')" || rc=$?
    if [ "$rc" -ne 0 ]; then
        warn "The start gate replays the whole erasure journal: accounts whose password or role"
        warn "ever changed may be deactivated, see docs/de/wiederherstellung.md."
        return 0
    fi
    if _restore_create_volume "$volume" \
            && _docker_run -i -v "$volume:/volume" "$BACKUP_IMAGE" \
                sh -c 'tar xf - -C /volume' < "$archive"; then
        info "$(awk -F'\t' '$1 == "SEED" { printf "Start gate: %s entries of the erasure journal are replayed, %s are older than the point.", $2, $3 }' <<< "$out")"
        # The point can be from a copy of the target that is ahead of the installation's.
        _startgate_expect_replay "$(awk -F'\t' '$1 == "SEED" { print $4 }' <<< "$out")"
        return 0
    fi
    docker volume rm "$volume" >/dev/null 2>&1 || true
    warn "The state of the start gate could not be written; it replays the whole erasure journal."
}
# Exit 0 for a state _restore_seed_startgate wrote and papaia-lifecycle has not replayed yet.
_RESTORE_SEED_UNUSED='[ -f /volume/startgate-seed ] &&
grep -q "\"pending_core\":true" /volume/startgate-state.json'

# The plain tar.gz stream of an encrypted archive, for `docker run -i` to unpack: the key
# goes in on standard input, the archive never lies on disk in clear.
# $1 snapshot, $2 archive
_restore_open_archive() {
    printf '%s\n' "$_RESTORE_IDENTITIES" \
        | py_cli restore-open --snapshot="$1" --archive="$2" --identity=-
}

# Create the volume $1 with the labels Compose would give it (lib/purge_volumes.py), so that
# the commands that delete data find it; without them when its project is not known.
_restore_create_volume() {
    local label
    local -a labels=()
    while IFS= read -r label; do
        [ -z "$label" ] || labels+=(--label "$label")
    done < <(py_cli volume-labels --volume="$1" < /dev/null | tr -d '\r')
    docker volume create "$1" ${labels[@]+"${labels[@]}"} > /dev/null
}

# $1 snapshot, $2 kind, $3 archive, $4 target, $5 owner
_restore_artifact() {
    local snapshot="$1" kind="$2" archive="$3" target="$4" owner="$5"
    local snapshot_mount
    snapshot_mount="$(_docker_hostpath "$snapshot")"

    if [ ! -f "$snapshot/$archive" ]; then
        warn "  archive missing in snapshot, skipping: $archive"
        return 1
    fi
    # The archive arrives on standard input (ARCHIVE=-) when it is encrypted.
    local encrypted="${_RESTORE_ENCRYPTED:-0}"

    case "$kind" in
        volume)
            # A copy that was kept is at least as new as the one of the point.
            if _list_contains "${_RESTORE_KEPT_VOLUMES:-}" "$target" \
                    && _volume_has_files "$target"; then
                info "  volume $target ($owner): kept as it is, the add-on's copy of its erasure journal"
                return 0
            fi
            info "  volume $target ($owner)"
            docker volume inspect "$target" >/dev/null 2>&1 || _restore_create_volume "$target"
            # lib/person.py: what was erased of a person is applied again from a journal:
            # those of the workplace and the search server (lib/core_journal.py), and that
            # of the memory with the lifecycle profile (papaia-memory applies it before it
            # starts). What was erased while none was kept is in no journal.
            case "$owner:$target" in
                addon:*) ;;
                *_qdrant-storage)
                    if py_cli core-journal-replays --module=knowledge-base > /dev/null 2>&1; then
                        warn "  $target: the erasure journal of the search server is applied before it starts."
                        warn "  A person erased while none was kept is not in it: if that was after this"
                        warn "  restore point, erase that person again."
                    else
                        warn "  $target: the search server keeps no erasure journal here. What was erased of a"
                        warn "  person after this restore point is back in it: erase those persons again."
                    fi ;;
                *_work-pgdata)
                    if py_cli core-journal-replays > /dev/null 2>&1; then
                        warn "  $target: the erasure journal of the workplace is applied before it starts."
                        warn "  A person erased while none was kept is not in it: if that was after this"
                        warn "  restore point, erase that person again."
                    else
                        warn "  $target: the workplace keeps no erasure journal. What was erased of a"
                        warn "  person after this restore point is back in it: erase those persons again."
                    fi ;;
                *_memory-pgdata)
                    if [ ! -f "${CONFIG_DIR:-}/overrides/docker-compose.memory-erasure-journal.override.yml" ]; then
                        warn "  $target: without the lifecycle profile the memory keeps no erasure journal. What"
                        warn "  was erased of a person after this restore point is back in it: erase it again."
                    fi ;;
            esac
            if [ "$encrypted" -eq 1 ]; then
                _restore_open_archive "$snapshot" "$archive" \
                    | _docker_run -i -e "ARCHIVE=-" -v "${target}:/volume" "$BACKUP_IMAGE" \
                        sh -c "$_RESTORE_VOLUME"
            else
                _docker_run \
                    -e "ARCHIVE=$archive" \
                    -v "${target}:/volume" \
                    -v "${snapshot_mount}:/backup" \
                    "$BACKUP_IMAGE" sh -c "$_RESTORE_VOLUME"
            fi
            ;;
        configdir|binddir)
            if [ "$kind" = "binddir" ] && [ ! -d "$target" ]; then
                # After the loss of the host, or when the folder was moved or deleted, it is
                # missing for an installed add-on as well: it is created. deployment.yaml
                # is the restored one here, the config dir is the first artifact of a whole
                # restore point. For an add-on that is not installed the tree would be
                # orphaned data.
                if [[ "$owner" != addon:* ]] || ! _addon_path "${owner#addon:}" >/dev/null 2>&1; then
                    warn "  bind mount target no longer exists and ${owner#addon:} is not installed," \
                        "skipping: $target"
                    return 1
                fi
            fi
            info "  $([ "$kind" = configdir ] && echo 'config dir' || echo 'bind mount') $target ($owner)"
            # The archive holds the mode and the owner of the folder itself, too.
            if ! mkdir -p "$target"; then
                warn "  cannot create $target; create it (sudo mkdir -p) and restore again"
                return 1
            fi
            # The config dir keeps its platform halt (state/): the restore point neither
            # lifts nor sets it, also when an archive holds one.
            local keep=""
            [ "$kind" = "configdir" ] && keep="state"
            if [ "$encrypted" -eq 1 ]; then
                _restore_open_archive "$snapshot" "$archive" \
                    | _docker_run -i -e "ARCHIVE=-" -e "KEEP=$keep" \
                        -v "$(_docker_hostpath "$target"):/target" \
                        "$BACKUP_IMAGE" sh -c "$_RESTORE_UNPACK"
            else
                _docker_run \
                    -e "ARCHIVE=$archive" \
                    -e "KEEP=$keep" \
                    -v "$(_docker_hostpath "$target"):/target" \
                    -v "${snapshot_mount}:/backup" \
                    "$BACKUP_IMAGE" sh -c "$_RESTORE_UNPACK"
            fi
            ;;
        *)
            warn "  unknown artifact kind '$kind', skipping"
            return 1
            ;;
    esac
}

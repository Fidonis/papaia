# shellcheck shell=bash
# papaia-ctl — upgrade command: move an installation to a release.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# ─────────────────────────────────────────────────────────────────────────
# The upgrade runs in two phases, split by the checkout:
#
#   phase 1 (this release)  stage 0 (target resolution, add-on and suite-matrix
#                           check, stage plan, image check, operator key check),
#                           stage 1 (restore point R0, write lock), stop,
#                           `git checkout <tag>`
#   phase 2 (target release) stage 2 (migrations, re-render, start), module
#                           stages 3-7 (`addon upgrade` per module), stage 8
#                           (write lock off, stage durations)
#
# The stage state and the write lock are kept by lib/upgrade_stages.py.
#
# Between them the script re-executes itself from the new tree. That is not
# cosmetic: bash reads the running script lazily, so replacing papaia-ctl
# underneath a live invocation can misparse whatever has not been read yet.
# It is also the correct division of labour -- the migrations, the render
# logic and the setup pass that belong to the target release are the ones
# that must run against the config bundle.
# ─────────────────────────────────────────────────────────────────────────

_UPGRADE_TMPDIR=""
_UPGRADE_WORKTREE=""
# The rollback key stage 0 made, until stage 1 began the run with it (lib/rollback_key.py).
_UPGRADE_NEW_KEY=""
# The stage a failure is recorded against.
_UPGRADE_STAGE="core"

_upgrade_cleanup() {
    if [ -n "$_UPGRADE_WORKTREE" ]; then
        git -C "$REPO_ROOT" worktree remove --force "$_UPGRADE_WORKTREE" >/dev/null 2>&1 || true
        _UPGRADE_WORKTREE=""
    fi
    if [ -n "$_UPGRADE_TMPDIR" ]; then
        rm -rf "$_UPGRADE_TMPDIR"
        _UPGRADE_TMPDIR=""
    fi
    # A run that stopped before stage 1 began needs no way back.
    if [ -n "$_UPGRADE_NEW_KEY" ]; then
        py_cli rollback-key discard --upgrade-id="$_UPGRADE_NEW_KEY" >/dev/null 2>&1 || true
        _UPGRADE_NEW_KEY=""
    fi
    return 0
}

# $1 = from version, $2 = to version, $3 = result, rest = key=value details
_upgrade_log() {
    local from="$1" to="$2" result="$3"
    shift 3
    printf '%s upgrade from=%s to=%s result=%s %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$from" "$to" "$result" "$*" \
        >> "$CONFIG_DIR/upgrade.log" 2>/dev/null || true
    return 0
}

# The first line of a way back to release $1, before the checkout moves: that release does not
# know the services and add-ons that came later, so its own teardown can leave networks of them,
# and with PAPAIA_SUBNET_POOL its `start` refuses over one of an add-on it does not know.
# Harmless when the stack is stopped already.
_upgrade_stop_step() {
    error "    papaia-ctl stop --clean-up --addons --config-dir=$CONFIG_DIR  # before the checkout: $1 does not know what came later"
}

# A line of the way back, after the checkout moved to release $1: its papaia-ctl refuses
# `restore` and `start` while the runtime environment is the one of another release or of a
# container. `setup --help` builds it and changes nothing else.
_upgrade_runtime_step() {
    error "    papaia-ctl setup --help >/dev/null  # builds the runtime environment of $1"
}

# Same invocation as py_cli, but against a different core tree: the running
# code evaluates a candidate checkout (mirrors `addon check --target-core`), on that
# tree's runtime environment (lib/sh/runtime.sh, built before its first use).
_py_cli_at() {
    local root="$1"; shift
    ctl_runtime_at "$root" || return 2
    PYTHONPATH="$REPO_ROOT/tools${PYTHONPATH:+:$PYTHONPATH}" \
        "$CTL_RUNTIME_AT_PYTHON" -P -m lib.cli --repo-root "$root" --config-dir "$CONFIG_DIR" \
        ${CTL_ANCHOR_FLAGS[@]+"${CTL_ANCHOR_FLAGS[@]}"} "$@"
}

# Print the pending migrations of a core tree as indented lines. Returns 1 when
# there are none, so callers can phrase the "nothing to do" case themselves.
# $1 = core tree, $2 = from version, $3 = to version
_upgrade_print_migrations() {
    local root="$1" from="$2" to="$3" found=1
    local marker id version rest
    while IFS=$'\t' read -r marker id version rest; do
        [ "$marker" = "MIGRATION" ] || continue
        found=0
        info "    $id  (ships with $version)"
    done < <(_py_cli_at "$root" upgrade-plan --from="$from" --to="$to" 2>/dev/null | tr -d '\r')
    return "$found"
}

# One correlation id for every audit row of this run (lib/backup_crypt.py reads it).
_upgrade_correlation() {
    if [ -z "${PAPAIA_CORRELATION_ID:-}" ]; then
        PAPAIA_CORRELATION_ID="$(py_cli new-correlation-id | tr -d '\r')" || exit 3
    fi
    export PAPAIA_CORRELATION_ID
}

# Stage 0 without a rollback key: the operator's backup key must open a check block
# encrypted to the backup recipients (lib/upgrade_stages.py). The key is read by the
# Python side and never written anywhere. $1 = --identity value, may be empty.
_upgrade_check_key() {
    local -a flags=()
    [ -n "$1" ] && flags+=(--identity="$1")
    py_cli upgrade-stage identity-check ${flags[@]+"${flags[@]}"} || return 2
}

# The add-on check of a core tree as JSON, for the stage plan. A refusal (exit 2) still
# writes its verdicts; anything else, or no output at all, means the check itself failed,
# and its error output is shown instead of planning on an empty result.
# $1 = core tree, $2 = output file, $3 = target version
_upgrade_addon_check() {
    local root="$1" out="$2" target="$3" rc=0 line
    _py_cli_at "$root" addon-check --json > "$out" 2> "$out.err" || rc=$?
    if { [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; } && [ -s "$out" ]; then
        rm -f "$out.err"
        return 0
    fi
    error "The add-on check against $target gave no result (exit $rc):"
    while IFS= read -r line; do
        error "    $line"
    done < "$out.err"
    rm -f "$out.err"
    return 1
}

# Record the answers stage 0 gave to the change manifests (ADR 0039) now that R0 holds
# changes/answers.json as it was: a rollback to R0 returns to the answers of the old
# version. A failure stops the upgrade under the write lock, before the stack is stopped
# or the checkout moves. $1 pending file, $2 upgrade id, $3 installed, $4 target version.
_upgrade_changes_record() {
    local pending="$1" upgrade_id="$2" current="$3" target="$4"
    [ -s "$pending" ] || return 0
    local -a flags=(--pending-file="$pending")
    [ -n "$upgrade_id" ] && flags+=(--upgrade-id="$upgrade_id")
    [ -n "$IMAGES_CORRELATION_ID" ] && flags+=(--correlation-id="$IMAGES_CORRELATION_ID")
    if ! py_cli change-record ${flags[@]+"${flags[@]}"}; then
        py_cli upgrade-stage record --stage=core --result=failed >/dev/null 2>&1 || true
        error "The answers to the change manifests could not be recorded. The stack still runs"
        error "and the checkout is unchanged; end the write lock with"
        error "'papaia-ctl upgrade --release-lock -y' before you try again."
        _upgrade_log "$current" "$target" failed "stage=record-changes"
        exit 3
    fi
}

# upgrade --accept-unlisted-images=NAME: each NAME an active add-on, given once, with a
# fresh upgrade or --resume (not --release-lock, --finalize or the second phase) that checks
# images (not --insecure-images). $1 insecure flag, $2 non-empty and not all zeros for
# another mode, $3 the second phase's --resume-from, rest the names. Returns 2 refused.
_upgrade_accept_check() {
    local insecure="$1" modes="$2" resume_from="$3" name active seen=" "
    shift 3
    if [ "$insecure" -eq 1 ]; then
        error "--accept-unlisted-images goes with the image check; --insecure-images skips it."
        return 2
    fi
    if [[ "$modes" == *1* ]] || [ -n "$resume_from" ]; then
        error "--accept-unlisted-images belongs to the upgrade itself or to --resume, not to --release-lock"
        error "or --finalize."
        return 2
    fi
    active=" $(py_cli active-addons 2>/dev/null | tr -d '\r' | tr '\n' ' ') "
    for name in "$@"; do
        if [[ "$seen" == *" $name "* ]]; then
            error "--accept-unlisted-images=$name is given twice."
            return 2
        fi
        seen+="$name "
        if [ -z "$name" ] || [[ "$name" == *" "* ]] || [[ "$active" != *" $name "* ]]; then
            error "--accept-unlisted-images=$name: $name is not an active add-on. It names one"
            error "active add-on, never the core. Nothing has been changed."
            return 2
        fi
    done
}

# `upgrade --resume --accept-unlisted-images=NAME`: the stage that still upgrades NAME hands
# the option to its `addon upgrade`, so that the add-on keeps the version it goes back to with
# `addon rollback`. For a run whose stage 0, of an earlier release, accepted only the images
# that ran then. A NAME without such a stage is named and left. $@ = the names.
_upgrade_accept_resume() {
    local out tag moved path name pending=" "
    out="$(py_cli upgrade-stage moved | tr -d '\r')" || exit 2
    while IFS=$'\t' read -r tag moved path; do
        [ "$tag" != "MOVED" ] || pending+="$moved "
    done <<< "$out"
    UPGRADE_ACCEPT_IMAGES=()
    for name in "$@"; do
        if [[ "$pending" == *" $name "* ]]; then
            UPGRADE_ACCEPT_IMAGES+=("$name")
        else
            warn "--accept-unlisted-images=$name: no stage still upgrades $name; nothing is accepted for it."
        fi
    done
}

# Record what stage 0 handed to the pending files of --accept-unlisted-images, with the
# target's checks (image-accept of the worktree, under the installed release key), one
# audit row per add-on. A failure stops the upgrade under the write lock, before the
# stack is stopped or the checkout moves. The files of a module of the suite no bill of
# materials lists are confirmed with them (addon-files-confirm, lib/provenance.py), as
# long as they are those the preflight showed ($_UPGRADE_TMPDIR/files-shown). $1
# worktree, $2 target, $3 installed version, $4 stage plan, rest the add-on names.
_upgrade_accept_record() {
    local worktree="$1" target="$2" current="$3" steps_file="$4" name pending
    shift 4
    for name in "$@"; do
        if ! _py_cli_at "$worktree" addon-files-confirm --name="$name" \
                --steps-file="$steps_file" --files-shown="$_UPGRADE_TMPDIR/files-shown" \
                --correlation-id="$IMAGES_CORRELATION_ID"; then
            py_cli upgrade-stage record --stage=core --result=failed >/dev/null 2>&1 || true
            error "The files of $name could not be confirmed for $target. The stack still runs"
            error "and the checkout is unchanged; end the write lock with"
            error "'papaia-ctl upgrade --release-lock -y' before you try again."
            _upgrade_log "$current" "$target" failed "stage=confirm-files addon=$name"
            exit 3
        fi
        pending="$_UPGRADE_TMPDIR/accept-$name"
        [ -s "$pending" ] || continue
        local -a accept=(--addon="$name" --pending-file="$pending" --command=upgrade
            --target-version="$target" --correlation-id="$IMAGES_CORRELATION_ID")
        [ -n "$IMAGES_ANCHOR" ] && accept+=(--anchor-fingerprint="$IMAGES_ANCHOR")
        # A pre-release core: the target's bill of scope test under the anchor of this command.
        [ -n "${TEST_TRUST_ANCHOR:-}" ] && accept+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
        if ! _py_cli_at "$worktree" image-accept ${accept[@]+"${accept[@]}"}; then
            py_cli upgrade-stage record --stage=core --result=failed >/dev/null 2>&1 || true
            error "The images of $name could not be accepted for $target. The stack still runs"
            error "and the checkout is unchanged; end the write lock with"
            error "'papaia-ctl upgrade --release-lock -y' before you try again."
            _upgrade_log "$current" "$target" failed "stage=accept-images addon=$name"
            exit 3
        fi
    done
}

# The pairings of a core tree's suite that wait for a decision, into UPGRADE_PAIRINGS_*
# (`pairing-open`, lib/pairing_approval.py). $1 = the target's worktree, which the installed
# code reads against the installed release key; empty for the checkout this command runs from.
_upgrade_pairings_read() {
    local root="$1" out key value
    local -a flags=()
    UPGRADE_PAIRINGS_SUITE="" UPGRADE_PAIRINGS_DIGEST="" UPGRADE_PAIRINGS_NOTE=""
    UPGRADE_PAIRINGS_OPEN=()
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        flags+=(--test-trust-anchor="$TEST_TRUST_ANCHOR" --correlation-id="$IMAGES_CORRELATION_ID")
    elif [ -n "$root" ]; then
        flags+=(--anchor="$IMAGES_ANCHOR")
    fi
    if [ -n "$root" ]; then
        out="$(_py_cli_at "$root" pairing-open ${flags[@]+"${flags[@]}"} | tr -d '\r')" || return 1
    else
        out="$(py_cli pairing-open ${flags[@]+"${flags[@]}"} | tr -d '\r')" || return 1
    fi
    while IFS=$'\t' read -r key value; do
        case "$key" in
            SUITE)  UPGRADE_PAIRINGS_SUITE="$value" ;;
            DIGEST) UPGRADE_PAIRINGS_DIGEST="$value" ;;
            NOTE)   UPGRADE_PAIRINGS_NOTE="$value" ;;
            OPEN)   UPGRADE_PAIRINGS_OPEN+=("$value") ;;
        esac
    done <<< "$out"
}

# $1 = info or warn
_upgrade_pairings_lines() {
    local line
    for line in ${UPGRADE_PAIRINGS_OPEN[@]+"${UPGRADE_PAIRINGS_OPEN[@]}"}; do
        "$1" "$line"
    done
}

# --approve-pairings=$1 names another list than the one just read: nothing is confirmed
# and nothing changes. $2 = the worktree of the list (empty: this checkout), $3 = 1 for a
# dry run, which writes no audit row either.
_upgrade_pairings_match() {
    local approved="$1" root="$2" dry_run="$3"
    [ "sha256:${approved#sha256:}" != "$UPGRADE_PAIRINGS_DIGEST" ] || return 0
    if [ "$dry_run" -eq 0 ] && [ -n "$UPGRADE_PAIRINGS_DIGEST" ]; then
        # Confirms nothing: it writes the audit row of the refused confirmation.
        if [ -n "$root" ]; then
            _py_cli_at "$root" pairing-confirm --approve-pairings="$approved" >/dev/null 2>&1 || true
        else
            py_cli pairing-confirm --approve-pairings="$approved" >/dev/null 2>&1 || true
        fi
    fi
    error "--approve-pairings does not match the pairing list (${UPGRADE_PAIRINGS_DIGEST:-it names none})."
    error "Nothing has been changed."
    exit 2
}

# Stage 0: the pairings of the target's suite, and --approve-pairings=$3 compared with its
# list before anything changes. $1 = the target's worktree, $2 = target version, $4 = 1 for
# a dry run. What the option confirms is set in UPGRADE_APPROVE_PAIRINGS.
_upgrade_pairings_stage0() {
    local worktree="$1" target="$2" approved="$3" dry_run="$4"
    UPGRADE_PAIRINGS_OPEN=()
    if [ -z "$IMAGES_ANCHOR" ] && [ -z "${TEST_TRUST_ANCHOR:-}" ] ||
            ! _upgrade_pairings_read "$worktree"; then
        if [ -n "$approved" ]; then
            error "--approve-pairings: the pairing list of $target cannot be checked here."
            error "Nothing has been changed."
            exit 2
        fi
        warn "The pairings of $target cannot be shown; 'papaia-ctl pairing list' shows them after the upgrade."
        return 0
    fi
    [ -n "$approved" ] || return 0
    _upgrade_pairings_match "$approved" "$worktree" "$dry_run"
    if [ "${#UPGRADE_PAIRINGS_OPEN[@]}" -eq 0 ]; then
        warn "--approve-pairings is not used: no pairing of $target waits for a decision."
    else
        UPGRADE_APPROVE_PAIRINGS="$approved"
    fi
}

# Shows the pairings that wait and, on a terminal and without -y, asks once whether to
# confirm them (default: no); -y never confirms. $1 = 1 with -y, $2 = 1 for a dry run.
_upgrade_pairings_decide() {
    local assume_yes="$1" dry_run="$2"
    [ "${#UPGRADE_PAIRINGS_OPEN[@]}" -gt 0 ] || return 0
    info "Pairings of suite $UPGRADE_PAIRINGS_SUITE that are not confirmed yet:"
    _upgrade_pairings_lines info
    info "sha256 of the list: $UPGRADE_PAIRINGS_DIGEST"
    info "$UPGRADE_PAIRINGS_NOTE"
    if [ "$dry_run" -eq 1 ]; then
        info "A dry run confirms nothing. --approve-pairings=$UPGRADE_PAIRINGS_DIGEST confirms them with the upgrade."
    elif [ -n "$UPGRADE_APPROVE_PAIRINGS" ]; then
        info "They are confirmed (--approve-pairings) before the stack starts."
    elif [ "$assume_yes" -eq 0 ] && is_tty; then
        if confirm "Confirm these pairings ($UPGRADE_PAIRINGS_DIGEST)?" "N"; then
            UPGRADE_APPROVE_PAIRINGS="$UPGRADE_PAIRINGS_DIGEST"
        else
            warn "Pairings not confirmed; nothing of them is assigned. The upgrade goes on."
        fi
    else
        warn "Pairings not confirmed: -y never confirms exchange rights, and without a terminal only"
        warn "--approve-pairings does. The upgrade goes on."
    fi
}

# Confirms what was decided before the checkout moved (or with --resume), so the realm sync
# of the start that follows assigns it. A refusal does not stop the upgrade.
_upgrade_confirm_pairings() {
    [ -n "$UPGRADE_APPROVE_PAIRINGS" ] || return 0
    local -a flags=()
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        flags+=(--test-trust-anchor="$TEST_TRUST_ANCHOR" --correlation-id="$IMAGES_CORRELATION_ID")
    fi
    info "Confirming the pairings..."
    if py_cli pairing-confirm --approve-pairings="$UPGRADE_APPROVE_PAIRINGS" ${flags[@]+"${flags[@]}"}; then
        UPGRADE_APPROVE_PAIRINGS=""
    else
        warn "The pairings were not confirmed (see above); the upgrade goes on."
    fi
}

# `upgrade --resume`: the pairings of the suite of this checkout. $1 = --approve-pairings,
# $2 = 1 with -y, $3 = 1 when the core stage runs again, whose start assigns them.
_upgrade_pairings_resume() {
    local approved="$1" assume_yes="$2" core_due="$3"
    if ! _upgrade_pairings_read ""; then
        if [ -n "$approved" ]; then
            error "--approve-pairings: the pairing list of this checkout cannot be checked."
            error "Nothing has been changed."
            exit 2
        fi
        return 0
    fi
    [ -z "$approved" ] || _upgrade_pairings_match "$approved" "" 0
    if [ "${#UPGRADE_PAIRINGS_OPEN[@]}" -eq 0 ]; then
        [ -z "$approved" ] || warn "--approve-pairings is not used: no pairing waits for a decision."
        return 0
    fi
    UPGRADE_APPROVE_PAIRINGS="$approved"
    if [ "$core_due" -eq 1 ]; then
        _upgrade_pairings_decide "$assume_yes" 0
    elif [ -n "$approved" ]; then
        # No start of the core follows: confirmed now, and the realm sync assigns them.
        _upgrade_confirm_pairings
        py_cli keycloak-role-sync ||
            warn "The realm does not have them yet: 'papaia-ctl keycloak-role-sync' retries."
    fi
}

# The closing report: the pairings of the installed suite nobody confirmed. It never
# fails the run.
_upgrade_pairings_report() {
    if ! _upgrade_pairings_read ""; then
        warn "The pairings of the installed suite cannot be read: see 'papaia-ctl pairing list'."
        return 0
    fi
    [ "${#UPGRADE_PAIRINGS_OPEN[@]}" -gt 0 ] || return 0
    warn "Pairings of suite $UPGRADE_PAIRINGS_SUITE not confirmed: ${#UPGRADE_PAIRINGS_OPEN[@]}. Nothing of them is assigned:"
    _upgrade_pairings_lines warn
    warn "Confirm them with:"
    warn "    papaia-ctl pairing confirm --approve-pairings=$UPGRADE_PAIRINGS_DIGEST --config-dir=$CONFIG_DIR"
    warn "    papaia-ctl start --config-dir=$CONFIG_DIR"
}

cmd_upgrade() {
    local config_dir="$DEFAULT_CONFIG_DIR" version="" force=0
    local assume_yes=0 dry_run=0 insecure_images=0 external_proxy_checked=0 exclude_volumes=""
    local identity="" stage_sel="" resume=0 release_lock=0 finalize=0 no_rollback_key=0
    local answers_file="" verify_changes=0 json=0 approve_pairings=""
    UPGRADE_APPROVE_PAIRINGS=""
    local -a addon_paths=() accept_addons=()
    local resume_from="" resume_target="" resume_restore_point=""
    local resume_anchor="" resume_correlation="" resume_stages="" resume_started=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --version=*) version="${1#*=}" ;;
            --no-backup)
                error "--no-backup is no longer accepted: the upgrade always takes restore point"
                error "R0 first, so that a failed stage can go back to it. Nothing has been changed."
                exit 2
                ;;
            --identity=*) identity="${1#*=}" ;;
            --stage=*) stage_sel="${1#*=}" ;;
            --addon-path=*) addon_paths+=(--addon-path="${1#*=}") ;;
            --accept-names=*) UPGRADE_ACCEPT_NAMES+=("${1#*=}") ;;
            --resume) resume=1 ;;
            --release-lock) release_lock=1 ;;
            --finalize) finalize=1 ;;
            --no-rollback-key) no_rollback_key=1 ;;
            --force) force=1 ;;
            # Volumes R0 leaves out on purpose (model caches); R0 does not hold them.
            --exclude-volume=*) exclude_volumes="${exclude_volumes:+$exclude_volumes,}${1#*=}" ;;
            --external-proxy-checked) external_proxy_checked=1 ;;
            --dry-run) dry_run=1 ;;
            --insecure-images) insecure_images=1 ;;
            # The answers to the change manifests (papaia.upgrade-answers/1, ADR 0039).
            --answers=*) answers_file="${1#*=}" ;;
            --verify-changes) verify_changes=1 ;;
            --json) json=1 ;;
            # Confirms the pairing list with exactly this sha256 (`-y` never does).
            --approve-pairings=*)
                approve_pairings="${1#*=}"
                if ! [[ "$approve_pairings" =~ ^(sha256:)?[0-9a-f]{64}$ ]]; then
                    error "Invalid --approve-pairings value: expected the sha256 of the pairing list (sha256:<64 hex digits>)"
                    exit 2
                fi
                ;;
            # Never stored: names one active add-on whose images the target does not list.
            --accept-unlisted-images=*) accept_addons+=("${1#*=}") ;;
            -y|--yes) assume_yes=1 ;;
            --resume-from=*) resume_from="${1#*=}" ;;
            --resume-target=*) resume_target="${1#*=}" ;;
            --resume-restore-point=*) resume_restore_point="${1#*=}" ;;
            --resume-anchor=*) resume_anchor="${1#*=}" ;;
            --resume-correlation-id=*) resume_correlation="${1#*=}" ;;
            --resume-stages=*) resume_stages="${1#*=}" ;;
            --resume-started=*) resume_started="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for upgrade: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    if [ "$json" -eq 1 ]; then
        if [ "$dry_run" -ne 1 ]; then
            error "--json lists the change manifest entries of a dry run: add --dry-run."
            exit 2
        fi
        # The listing alone on standard output; every other message on standard error.
        exec 4>&1 1>&2
    fi
    _require_setup_done
    if [ -n "$approve_pairings" ] && [ "$release_lock$finalize$verify_changes" != "000" ]; then
        error "--approve-pairings goes with an upgrade or 'upgrade --resume' only."
        exit 2
    fi
    if [ "$verify_changes" -eq 1 ]; then
        # The verify of every required action an upgrade recorded as open (ADR 0039).
        py_cli change-verify
        return $?
    fi
    if [ -n "$answers_file" ] && [ ! -f "$answers_file" ]; then
        error "--answers=$answers_file: no such file. Nothing has been changed."
        exit 2
    fi
    if [ "${#accept_addons[@]}" -gt 0 ]; then
        _upgrade_accept_check "$insecure_images" "$release_lock$finalize" \
            "$resume_from" ${accept_addons[@]+"${accept_addons[@]}"} || exit 2
    fi
    local distributed=0 mode
    mode="$(_topology_mode)" || exit 3
    [ "$mode" = "distributed" ] && distributed=1
    # The upgrade's own backup, stop and start are not held up by the lock it takes (and
    # a retry by the lock an earlier attempt left).
    [ "$distributed" -eq 1 ] && UPGRADE_IN_PROGRESS=1
    # The rollback key goes with a restore point of this host's backup; a distributed
    # installation checks the operator key in stage 0 instead.
    [ "$distributed" -eq 1 ] && no_rollback_key=1

    if [ "$release_lock" -eq 1 ]; then
        if [ "$assume_yes" -eq 0 ]; then
            if ! is_tty; then
                error "Refusing to release the write lock without confirmation. Re-run with -y."
                exit 2
            fi
            if ! confirm "Release the write lock of the unfinished upgrade?" "N"; then
                error "Aborted."
                exit 3
            fi
        fi
        _upgrade_correlation
        py_cli upgrade-stage release-lock || exit 2
        return 0
    fi

    if [ "$finalize" -eq 1 ]; then
        if [ "$assume_yes" -eq 0 ]; then
            if ! is_tty; then
                error "Refusing to delete the rollback key without confirmation. Re-run with -y."
                exit 2
            fi
            if ! confirm "Delete the rollback key? Going back then needs the operator key." "N"; then
                error "Aborted."
                exit 3
            fi
        fi
        _upgrade_correlation
        py_cli upgrade-stage finalize || exit 2
        py_cli ctl-runtime-prune || warn "Old runtime environments of papaia-ctl were not removed (see above)."
        return 0
    fi

    if [ "$resume" -eq 1 ]; then
        _upgrade_correlation
        # A finished run with required actions still open (after_lock): only their verify.
        local settled=0
        py_cli change-verify --if-finished || settled=$?
        if [ "$settled" -ne 10 ]; then
            [ -z "$approve_pairings" ] ||
                warn "--approve-pairings is not used: the upgrade is finished; see 'papaia-ctl pairing list'."
            return "$settled"
        fi
        if [ "${#accept_addons[@]}" -gt 0 ]; then
            _upgrade_accept_resume ${accept_addons[@]+"${accept_addons[@]}"}
        fi
        local resumed key value r_from="" r_to="" r_point="" r_key=0 r_core_due=0
        resumed="$(py_cli upgrade-stage resume-check | tr -d '\r')" || exit 2
        while IFS=$'\t' read -r key value; do
            case "$key" in
                FROM) r_from="$value" ;;
                TO) r_to="$value" ;;
                RESTORE_POINT) r_point="$value" ;;
                ROLLBACK_KEY) [ "$value" = "1" ] && r_key=1 ;;
                # R0 written unencrypted by the release that began the run: no key needed.
                R0_PLAIN) [ "$value" = "1" ] && r_key=1 ;;
                CORE_DUE) [ "$value" = "1" ] && r_core_due=1 ;;
            esac
        done <<< "$resumed"
        # The run's rollback key is the way back; without it the operator key is checked.
        if [ "$r_key" != "1" ] || [ -n "$identity" ]; then
            _upgrade_check_key "$identity" || exit 2
        fi
        _upgrade_pairings_resume "$approve_pairings" "$assume_yes" "$r_core_due"
        if [ "$r_core_due" -eq 1 ]; then
            _upgrade_continue_core "$r_from" "$r_to" "$r_point" "$force" "$distributed" \
                "$insecure_images" "$stage_sel"
            return 0
        fi
        _upgrade_module_stages "$r_from" "$r_to" "$r_point" "$stage_sel" "$force" \
            "$insecure_images"
        return 0
    fi

    if [ -n "$resume_from" ]; then
        if [ -z "$resume_target" ]; then
            error "--resume-from requires --resume-target. Both are set by papaia-ctl itself."
            exit 2
        fi
        # Handed over by the first phase, never stored: the second phase checks the
        # images against the release key of the core that was installed, and audits
        # under the same correlation id (lib/images.py validates both).
        IMAGES_ANCHOR="$resume_anchor"
        IMAGES_CORRELATION_ID="$resume_correlation"
        [ -n "$resume_correlation" ] && PAPAIA_CORRELATION_ID="$resume_correlation"
        _upgrade_correlation
        if [ -z "$resume_anchor" ] && [ "$insecure_images" -eq 0 ] \
                && [ -z "${TEST_TRUST_ANCHOR:-}" ]; then
            _upgrade_bootstrap_notice "$resume_target"
        fi
        if ! [[ "$resume_started" =~ ^[0-9]{1,12}$ ]]; then
            resume_started="$(date +%s)"
        fi
        # Decided by the first phase, which asked; this one never asks.
        UPGRADE_APPROVE_PAIRINGS="$approve_pairings"
        _upgrade_adopt "$resume_from" "$resume_target" "$resume_restore_point" "$force"
        _upgrade_apply "$resume_from" "$resume_target" "$resume_restore_point" "$force" \
            "$distributed" "$insecure_images" "$resume_stages" "$resume_started"
        return 0
    fi

    trap _upgrade_cleanup EXIT INT TERM

    # --- preflight --------------------------------------------------------
    local git_problem line
    if ! git_problem="$(git -C "$REPO_ROOT" rev-parse --git-dir 2>&1 >/dev/null)"; then
        # A .git that git will not use is not a missing checkout: name git's own reason
        # (another owner, a damaged repository, no git at all) instead of asking for a
        # fresh clone.
        if [ -e "$REPO_ROOT/.git" ]; then
            error "git cannot use the checkout $REPO_ROOT:"
            while IFS= read -r line; do
                [ -n "$line" ] && error "  $line"
            done <<< "$git_problem"
            error "'upgrade' moves the checkout to a release tag, so git must be able to use it."
            exit 2
        fi
        error "$REPO_ROOT is not a git checkout."
        error "'upgrade' moves the checkout to a release tag, so it needs one."
        error "Re-clone with 'git clone https://github.com/Fidonis/papaia.git' and re-run"
        error "'papaia-ctl setup --config-dir=$CONFIG_DIR' against your existing config directory."
        exit 2
    fi
    # Only tracked modifications block: git refuses the checkout itself if an
    # untracked file were about to be overwritten, and every file papaia-ctl
    # writes into the checkout (src/**/.env, the generated realm JSON) is
    # gitignored, so a healthy installation is clean here.
    if [ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no)" ]; then
        error "The checkout has uncommitted changes to tracked files:"
        git -C "$REPO_ROOT" status --short --untracked-files=no >&2
        error "Commit, stash or discard them first — the upgrade has to move the checkout"
        error "to a release tag and would otherwise take your edits with it."
        exit 2
    fi

    info "Fetching release tags..."
    # lib/upgrade_fetch.py: it never asks a question and ends after a time limit. Standard
    # input stays with this command: `--identity=-` reads the key from it later.
    local fetch_reason
    if ! fetch_reason="$(py_cli upgrade-fetch < /dev/null | tr -d '\r')"; then
        warn "Could not reach the remote: ${fetch_reason:-no reason given (see above)}"
        warn "Falling back to the tags already in this checkout —"
        warn "a newer release may exist that is not visible here."
    fi

    _UPGRADE_TMPDIR="$(mktemp -d)"
    local tags_file="$_UPGRADE_TMPDIR/tags"
    git -C "$REPO_ROOT" tag --list > "$tags_file"

    # --- resolve target ---------------------------------------------------
    local -a resolve_flags=()
    [ -n "$version" ] && resolve_flags+=(--version="$version")
    local resolved
    # tr -d '\r': on Windows the interpreter emits CRLF and IFS=$'\t' leaves the
    # CR on the last field — a tag name ending in CR matches no ref.
    if ! resolved="$(py_cli upgrade-resolve --tags-file="$tags_file" \
            ${resolve_flags[@]+"${resolve_flags[@]}"} | tr -d '\r')"; then
        exit 3
    fi

    local current="" target="" tag="" status=""
    local key value
    while IFS=$'\t' read -r key value; do
        case "$key" in
            CURRENT) current="$value" ;;
            TARGET)  target="$value" ;;
            TAG)     tag="$value" ;;
            STATUS)  status="$value" ;;
        esac
    done <<< "$resolved"

    if [ "$status" = "up-to-date" ]; then
        # A run to this target whose core stage did not complete (its start failed, for
        # one) has stamped the target already: the retry its failure report names would
        # find nothing to do. It is continued here, as `upgrade --resume` does.
        if _upgrade_core_due_for "$current"; then
            if [ "$dry_run" -eq 1 ]; then
                warn "The upgrade to $current is unfinished: its core stage did not complete."
                warn "Without --dry-run, 'papaia-ctl upgrade' continues it."
                return 0
            fi
            local -a again=(--resume --config-dir="$CONFIG_DIR")
            [ -n "$identity" ] && again+=(--identity="$identity")
            [ "$force" -eq 1 ] && again+=(--force)
            [ "$insecure_images" -eq 1 ] && again+=(--insecure-images)
            [ "$assume_yes" -eq 1 ] && again+=(-y)
            [ -n "$approve_pairings" ] && again+=(--approve-pairings="$approve_pairings")
            local item
            for item in ${accept_addons[@]+"${accept_addons[@]}"}; do
                again+=(--accept-unlisted-images="$item")
            done
            info "The upgrade to $current is unfinished: its core stage did not complete. Continuing it."
            cmd_upgrade ${again[@]+"${again[@]}"}
            return $?
        fi
        success "Already at $current — no newer release available."
        [ -z "$approve_pairings" ] ||
            warn "--approve-pairings is not used: nothing to upgrade; see 'papaia-ctl pairing list'."
        return 0
    fi

    info "Upgrade: $current → $target ($tag)"

    # An unfinished run to the same target keeps its restore point; one to another target
    # has to be finished or abandoned first.
    local kept_point
    kept_point="$(py_cli upgrade-stage restore-point --target="$target" | tr -d '\r')" || exit 2

    # --- trust anchor -------------------------------------------------------
    # The release key of the installed core vouches for the target; the target's own
    # key only counts when the installed one signed its rotation (lib/images.py).
    # With --test-trust-anchor (a pre-release core, this command only) the target's bill of
    # materials of scope test is checked against that key instead (lib/prerelease_anchor.py).
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        IMAGES_ANCHOR=""
    elif IMAGES_ANCHOR="$(py_cli image-trust-anchor)"; then
        :
    elif [ "$insecure_images" -eq 1 ]; then
        IMAGES_ANCHOR=""
        warn "This installation pins no release key; --insecure-images skips the image check."
    else
        error "This installation pins no release key ($REPO_ROOT/compat/release-key.pub),"
        error "so the images of $target cannot be checked. Nothing has been changed."
        error "Re-run with --insecure-images to upgrade without the image check."
        exit 2
    fi
    IMAGES_CORRELATION_ID="$(py_cli new-correlation-id)"
    # The audit rows of the add-on check carry the run's id as well (the last one counts).
    [ -n "${TEST_TRUST_ANCHOR:-}" ] &&
        CTL_ANCHOR_FLAGS+=(--addon-test-anchor-correlation="$IMAGES_CORRELATION_ID")
    PAPAIA_CORRELATION_ID="$IMAGES_CORRELATION_ID"
    export PAPAIA_CORRELATION_ID
    # Rollback keys of earlier runs whose window is over go now.
    py_cli rollback-key sweep || true
    # A retry continues the run it keeps, with that run's rollback key or without one: a run
    # begun with --no-rollback-key needs the operator key on every retry as well. A run an
    # earlier release began and this one took over has no rollback key either, but its R0
    # was written unencrypted and opens without a key: that is its way back.
    local kept_key=0
    if [ -n "$kept_point" ]; then
        local kept_out k_name k_value
        kept_out="$(py_cli upgrade-stage kept-key --target="$target" | tr -d '\r')" || exit 2
        while IFS=$'\t' read -r k_name k_value; do
            case "$k_name" in
                ROLLBACK_KEY|R0_PLAIN) [ "$k_value" = "1" ] && kept_key=1 ;;
            esac
        done <<< "$kept_out"
    fi
    local needs_identity=0
    if [ "$no_rollback_key" -eq 1 ] || { [ -n "$kept_point" ] && [ "$kept_key" -eq 0 ]; }; then
        needs_identity=1
    fi

    # The commit the tag names now: what is checked below is what is checked out later.
    local commit
    if ! commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "$tag^{commit}")" ||
            [ -z "$commit" ]; then
        error "Could not resolve $tag. Does the tag exist?"
        exit 3
    fi

    # --- add-on gate + migration preview ----------------------------------
    # A worktree of the target tag is the honest way to answer both questions
    # before anything is touched: it carries the target's ADDON_API window and
    # its migration directory.
    local worktree="$_UPGRADE_TMPDIR/target"
    if ! git -C "$REPO_ROOT" worktree add --detach --quiet "$worktree" "$commit" 2>/dev/null; then
        error "Could not check out $tag for inspection. Does the tag exist?"
        exit 3
    fi
    _UPGRADE_WORKTREE="$worktree"
    # The target's runtime environment, hash-checked and built before the plan runs on it;
    # the second phase switches to it (environments are kept by lock, so rollback finds
    # this release's again).
    if ! ctl_runtime_at "$worktree"; then
        error "Nothing has been changed."
        exit 2
    fi

    # Stage 0: the stage plan. Each module either gets the checkout named with
    # --addon-path, stays (the target still accepts it), or stops the upgrade here;
    # with --force such a module is stopped and blocked instead.
    local check_file="$_UPGRADE_TMPDIR/addon-check.json" steps_file="$_UPGRADE_TMPDIR/steps.json"
    if ! _upgrade_addon_check "$worktree" "$check_file" "$target"; then
        error "Nothing has been changed."
        exit 2
    fi
    local -a plan_flags=(--check-file="$check_file" --target="$target" \
        --target-core="$worktree" --out="$steps_file")
    [ "$force" -eq 1 ] && plan_flags+=(--force)
    [ -n "$stage_sel" ] && plan_flags+=(--stage="$stage_sel")
    local plan_text
    if ! plan_text="$(py_cli upgrade-stage plan ${plan_flags[@]+"${plan_flags[@]}"} \
            ${addon_paths[@]+"${addon_paths[@]}"} | tr -d '\r')"; then
        error "Nothing has been changed."
        exit 2
    fi

    local -a check_flags=()
    [ "$force" -eq 1 ] && check_flags+=(--force)
    info "Checking active add-ons against $target..."
    if ! _py_cli_at "$worktree" addon-check ${check_flags[@]+"${check_flags[@]}"}; then
        error "Add-on compatibility check failed against $target. Nothing has been changed."
        error "Update the add-ons first, or re-run with --force to upgrade anyway."
        exit 2
    fi

    # Stage 0: the images the installation runs after the upgrade and those of the active
    # add-ons against the target's bill of materials, that bill against the installed
    # release key, before anything is backed up, stopped or moved. On one host that is the
    # target's project with the installed profiles and accelerator variants (see
    # _verify_images); a distributed installation checks every pin of the target,
    # because its services start on other nodes. The second phase's start checks the ones
    # it runs again after the render, before the first container.
    local verified=0 tree=installed
    [ "$distributed" -eq 1 ] && tree=1
    # The add-ons this run moves (--addon-path), as the plan read them: what their new version
    # starts is checked here as well, not first in their stage, with the core on the target.
    ADDON_IMAGE_MOVED=()
    if [ "${#addon_paths[@]}" -gt 0 ] && [ "$insecure_images" -eq 0 ]; then
        local moved_out m_tag m_name m_path
        moved_out="$(py_cli upgrade-stage moved --steps-file="$steps_file" | tr -d '\r')" || exit 2
        while IFS=$'\t' read -r m_tag m_name m_path; do
            [ "$m_tag" != "MOVED" ] || ADDON_IMAGE_MOVED+=("$m_name=$m_path")
        done <<< "$moved_out"
    fi
    _addon_image_flags
    # --accept-unlisted-images=NAME: images of NAME the target does not list are shown and
    # handed to a pending file, accepted only once stage 0 has passed and R0 is taken. An
    # add-on that moves is shown as the manifest of its new version declares it.
    local -a accept_flags=()
    local accept_name accept_path item
    for accept_name in ${accept_addons[@]+"${accept_addons[@]}"}; do
        accept_path=""
        for item in ${ADDON_IMAGE_MOVED[@]+"${ADDON_IMAGE_MOVED[@]}"}; do
            [ "${item%%=*}" != "$accept_name" ] || accept_path="${item#*=}"
        done
        [ -n "$accept_path" ] || accept_path="$(_addon_path "$accept_name")"
        accept_flags+=("--accept-unlisted=$accept_name=$_UPGRADE_TMPDIR/accept-$accept_name=$accept_path")
    done
    ( _verify_images upgrade "$worktree" "" "$tree" "$insecure_images" \
        ${ADDON_IMAGE_FLAGS[@]+"${ADDON_IMAGE_FLAGS[@]}"} \
        ${accept_flags[@]+"${accept_flags[@]}"} ) || verified=$?
    _addon_image_files_remove
    if [ "$verified" -ne 0 ]; then
        error "Nothing has been changed."
        exit 2
    fi

    # The pairings the target's suite brings: what --approve-pairings names is compared now,
    # the question follows the confirmation of the upgrade.
    _upgrade_pairings_stage0 "$worktree" "$target" "$approve_pairings" "$dry_run"

    info "Migrations to run:"
    local migrations_due=1
    if ! _upgrade_print_migrations "$worktree" "$current" "$target"; then
        info "    none"
        migrations_due=0
    fi

    # Stage 0, last: what stage 1 (R0: recipients, confirmed target, room) and the render
    # of stage 2 (the target's configuration from the overlays as they are) would refuse,
    # every finding at once, before anything is backed up, stopped or moved.
    local -a preflight_flags=(--steps-file="$steps_file")
    [ -n "$kept_point" ] && preflight_flags+=(--kept-restore-point)
    [ "$migrations_due" -eq 1 ] && preflight_flags+=(--migrations-due)
    [ "$external_proxy_checked" -eq 1 ] && preflight_flags+=(--external-proxy-checked)
    for accept_name in ${accept_addons[@]+"${accept_addons[@]}"}; do
        preflight_flags+=(--accept-files="$accept_name")
    done
    [ "${#accept_addons[@]}" -gt 0 ] && preflight_flags+=(--files-out="$_UPGRADE_TMPDIR/files-shown")
    info "Checking the restore point and the target's configuration..."
    if ! _py_cli_at "$worktree" upgrade-preflight \
            ${preflight_flags[@]+"${preflight_flags[@]}"}; then
        error "The upgrade would stop at the findings above. Nothing has been changed."
        exit 2
    fi

    if [ "$distributed" -eq 1 ]; then
        # Stop the world: every node moves to the same release in one run, so every node
        # has to answer before anything is touched.
        info "Checking that every node answers..."
        py_cli cluster-upgrade-check || exit 3
        # Here, not when the migrations run: by then the stack is down and the checkout moved.
        info "Checking where the migrations run..."
        _py_cli_at "$worktree" upgrade-plan --from="$current" --to="$target" --check-markers \
            >/dev/null || exit 3
    fi

    # Stage 0: what the new checkouts of the add-on stages bring is confirmed here
    # (ADR 0049), before anything changes. A dry run asks for nothing and only shows it.
    if [ "${#addon_paths[@]}" -gt 0 ]; then
        local -a name_flags=()
        local item confirmed="" names_rc=0 key value
        for item in ${UPGRADE_ACCEPT_NAMES[@]+"${UPGRADE_ACCEPT_NAMES[@]}"}; do
            name_flags+=(--accept-names="$item")
        done
        if [ "$dry_run" -eq 1 ]; then
            _py_cli_at "$worktree" addon-names-stage ${addon_paths[@]+"${addon_paths[@]}"} \
                ${name_flags[@]+"${name_flags[@]}"} </dev/null >/dev/null || names_rc=$?
            # 4: a confirmation is missing, which the output above shows.
            if [ "$names_rc" -ne 0 ] && [ "$names_rc" -ne 4 ]; then
                error "Nothing has been changed."
                exit "$names_rc"
            fi
        else
            confirmed="$(_py_cli_at "$worktree" addon-names-stage ${addon_paths[@]+"${addon_paths[@]}"} \
                ${name_flags[@]+"${name_flags[@]}"})" || names_rc=$?
            if [ "$names_rc" -ne 0 ]; then
                error "Nothing has been changed."
                exit "$names_rc"
            fi
            while IFS=$'\t' read -r key value; do
                [ "$key" = "ACCEPT" ] && UPGRADE_ACCEPT_NAMES+=("${value%$'\r'}")
            done <<< "$confirmed"
        fi
    fi

    # Stage 0, last: the change manifests of the core and of the add-ons moved with
    # --addon-path between the installed and the target version (ADR 0039). Every answer
    # is given here, before R0 and the write lock; a dry run lists the entries. Run by the
    # installed code against the target's tree, as the image check is.
    local changes_file="$_UPGRADE_TMPDIR/changes.json"
    local -a change_flags=(--from="$current" --to="$target" --topology="$mode"
        --installed-root="$REPO_ROOT" --out="$changes_file")
    [ -n "$answers_file" ] && change_flags+=(--answers="$answers_file")
    [ "$dry_run" -eq 1 ] && change_flags+=(--dry-run)
    [ "$assume_yes" -eq 1 ] && change_flags+=(--yes)
    is_tty && change_flags+=(--interactive)
    local walk_fd=1
    if [ "$json" -eq 1 ]; then
        change_flags+=(--json)
        walk_fd=4
    fi
    if ! _py_cli_at "$worktree" change-walk ${change_flags[@]+"${change_flags[@]}"} \
            ${addon_paths[@]+"${addon_paths[@]}"} >&"$walk_fd"; then
        error "Nothing has been changed."
        exit 2
    fi

    info "Upgrade stages:"
    local line
    while IFS= read -r line; do
        [ -n "$line" ] && info "    $line"
    done <<< "$plan_text"

    if [ "$dry_run" -eq 1 ]; then
        if [ -n "$identity" ]; then
            _upgrade_check_key "$identity" || exit 2
        fi
        if [ "$needs_identity" -eq 0 ] && [ -n "$kept_point" ]; then
            info "The unfinished run keeps its rollback key: 'papaia-ctl rollback' needs no"
            info "operator key (--identity) until the window after the upgrade ends."
        elif [ "$needs_identity" -eq 0 ]; then
            info "Stage 0 makes a one-off rollback key for this upgrade and R0 is encrypted to"
            info "it as well: 'papaia-ctl rollback' then needs no operator key (--identity)"
            info "until the window after the upgrade ends."
        elif [ -z "$identity" ]; then
            info "Stage 0 needs the backup key of a recipient: there is no rollback key for"
            info "this upgrade, so pass --identity=FILE (or --identity=- for standard input)."
        fi
        if [ "${#accept_addons[@]}" -gt 0 ]; then
            info "The images shown above are not accepted by a dry run."
        fi
        _upgrade_pairings_decide "$assume_yes" 1
        _upgrade_cleanup
        success "dry run complete — nothing was changed."
        return 0
    fi

    # Stage 0, last check: without a way back nothing is started. Without a rollback key
    # (none asked for, or the kept run has none) the operator key must open a check block;
    # a key given anyway is checked as well.
    if [ "$needs_identity" -eq 1 ] || [ -n "$identity" ]; then
        _upgrade_check_key "$identity" || exit 2
    fi
    local upgrade_id=""
    if [ "$no_rollback_key" -eq 0 ] && [ -z "$kept_point" ]; then
        if _UPGRADE_NEW_KEY="$(py_cli rollback-key create | tr -d '\r')" &&
                [ -n "$_UPGRADE_NEW_KEY" ]; then
            upgrade_id="$_UPGRADE_NEW_KEY"
            info "Stage 0: a rollback key for this upgrade is kept on this host only."
        elif [ -n "$identity" ]; then
            _UPGRADE_NEW_KEY=""
            warn "No rollback key could be made; the way back needs the backup key checked above."
        else
            _UPGRADE_NEW_KEY=""
            error "No rollback key could be made for this upgrade."
            _upgrade_check_key "" || exit 2
        fi
    fi

    # --- confirm ----------------------------------------------------------
    warn "The upgrade will remove and recreate the containers (volumes are kept),"
    warn "move the checkout to $tag, run the migrations above, re-render the"
    warn "configuration and start the stack again."
    warn "From the restore point on, every module accepts reads only until the upgrade ends."
    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to upgrade without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        if ! confirm "Proceed with the upgrade to $target?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi
    # Before anything changes: confirmed by the second phase, before its start.
    _upgrade_pairings_decide "$assume_yes" 0

    # --- stage 1: restore point R0 and write lock --------------------------
    local restore_point=""
    if [ -n "$kept_point" ]; then
        restore_point="$kept_point"
        info "Restore point $restore_point of the unfinished upgrade to $target is kept as R0."
    else
        info "Stage 1: creating restore point R0..."
        local -a backup_flags=(--config-dir="$CONFIG_DIR")
        [ -n "$upgrade_id" ] && backup_flags+=(--rollback-key="$upgrade_id")
        [ -n "$exclude_volumes" ] && backup_flags+=(--exclude-volume="$exclude_volumes")
        cmd_backup ${backup_flags[@]+"${backup_flags[@]}"}
        restore_point="$LAST_BACKUP_ID"
        if [ -z "$restore_point" ]; then
            error "No restore point was created. Nothing has been changed."
            exit 3
        fi
        # An R0 that lacks an artifact cannot bring everything back: the upgrade stops here,
        # with -y as well, before the write lock, the stop and the checkout. Nothing has been
        # changed; the stack runs as before. cmd_backup replaced the EXIT trap.
        if [ "${LAST_BACKUP_RESULT:-ok}" != "ok" ] && [ "${LAST_BACKUP_FAILED:-0}" != "0" ]; then
            _upgrade_cleanup
            error "Restore point $restore_point is incomplete${LAST_BACKUP_FAILED_LIST:+: it lacks $LAST_BACKUP_FAILED_LIST}."
            error "The upgrade does not go on with a restore point that cannot bring everything"
            error "back, and -y does not change that. Nothing has been changed: the stack is running."
            error "Fix the cause named above (the backup target full? see 'papaia-ctl backup target check'),"
            error "or leave a volume out that can be filled again, such as a model cache, on purpose:"
            error "    papaia-ctl upgrade --exclude-volume=NAME ...   (a restore does not bring it back)"
            error "The incomplete point stays at the target; 'papaia-ctl backup-delete --restore-point=$restore_point' removes it."
            _upgrade_log "$current" "$target" failed "stage=restore-point reason=incomplete-R0"
            exit 3
        fi
    fi
    py_cli upgrade-stage begin --from="$current" --to="$target" \
        --restore-point="$restore_point" --steps-file="$steps_file" \
        ${upgrade_id:+--upgrade-id="$upgrade_id"} || exit 3
    _UPGRADE_NEW_KEY=""
    info "Write lock on: every module accepts reads only until the upgrade ends."
    _upgrade_changes_record "$changes_file" "$upgrade_id" "$current" "$target"
    local stage_started
    stage_started="$(date +%s)"

    # Stage 0 has passed and R0 holds the acceptances as they were: the images accepted
    # with --accept-unlisted-images are recorded now, checked once more against the
    # target's bill of materials, so the second phase's start runs them and a rollback to
    # R0 leaves none of them behind.
    _upgrade_accept_record "$worktree" "$target" "$current" "$steps_file" \
        ${accept_addons[@]+"${accept_addons[@]}"}

    # --- stop + move the checkout -----------------------------------------
    # --clean-up, i.e. `docker compose down`: the containers are REMOVED, not
    # merely stopped, for the same reason _restore_teardown gives in backup.sh.
    # Most core services bind-mount individual *files* out of the config dir
    # (prometheus.yml, librechat.yaml, settings.yml, keycloak.conf, ...), and a
    # stopped container keeps the mount source it was created with — under
    # Docker Desktop a proxy path derived from the file's inode. The render pass
    # further down replaces every one of those files, so starting such a
    # container again fails in the daemon with a missing mount source. Only a
    # recreated container resolves its binds afresh. Volumes are untouched.
    info "Stopping and removing the containers (volumes are kept)..."
    cmd_stop --clean-up --addons --config-dir="$CONFIG_DIR"

    # Modules the target does not accept (--force): stopped above, kept out from here on.
    local blocked
    blocked="$(py_cli upgrade-stage block | tr -d '\r')" || exit 3
    while IFS= read -r line; do
        [ -n "$line" ] && warn "$line is stopped and blocked until a version the target accepts is installed."
    done <<< "$blocked"

    # --- lock ---------------------------------------------------------------
    # From the moment the releases can differ until the upgrade has finished, a distributed
    # installation accepts nothing but the upgrade itself and the way back (restore).
    if [ "$distributed" -eq 1 ]; then
        py_cli cluster-lock --set --from="$current" --to="$target" \
            ${restore_point:+--restore-point="$restore_point"}
    fi

    _upgrade_cleanup  # the EXIT trap does not fire across the exec below

    info "Moving the checkout to $tag..."
    if ! git -C "$REPO_ROOT" checkout --detach --quiet "$commit"; then
        # Nothing moved: no reason to keep the installation locked.
        [ "$distributed" -eq 1 ] && py_cli cluster-lock --clear
        py_cli upgrade-stage record --stage=core --result=failed >/dev/null 2>&1 || true
        error "Could not check out $tag. The stack is stopped and the checkout is unchanged."
        error "Start it again with 'papaia-ctl start --addons', then end the write lock with"
        error "'papaia-ctl upgrade --release-lock -y'."
        _upgrade_log "$current" "$target" failed "stage=checkout"
        exit 3
    fi

    _upgrade_log "$current" "$target" checkout "restore_point=${restore_point:-none}"

    local -a resume_flags=(
        --config-dir="$CONFIG_DIR"
        --resume-from="$current"
        --resume-target="$target"
    )
    [ -n "$restore_point" ] && resume_flags+=(--resume-restore-point="$restore_point")
    [ -n "$stage_sel" ] && resume_flags+=(--resume-stages="$stage_sel")
    local accepted_names
    for accepted_names in ${UPGRADE_ACCEPT_NAMES[@]+"${UPGRADE_ACCEPT_NAMES[@]}"}; do
        resume_flags+=(--accept-names="$accepted_names")
    done
    [ -n "$UPGRADE_APPROVE_PAIRINGS" ] &&
        resume_flags+=(--approve-pairings="$UPGRADE_APPROVE_PAIRINGS")
    resume_flags+=(--resume-started="$stage_started")
    [ "$force" -eq 1 ] && resume_flags+=(--force)
    # This command's own second phase; the flag, the anchor and the correlation id are
    # never written anywhere.
    [ "$insecure_images" -eq 1 ] && resume_flags+=(--insecure-images)
    [ -n "$IMAGES_ANCHOR" ] && resume_flags+=(--resume-anchor="$IMAGES_ANCHOR")
    # The target's papaia-ctl takes it out again and refuses it unless it is a pre-release.
    [ -n "${TEST_TRUST_ANCHOR:-}" ] && resume_flags+=(--test-trust-anchor="${TEST_TRUST_ANCHOR:-}")
    resume_flags+=(--resume-correlation-id="$IMAGES_CORRELATION_ID")
    # Hand off through the interpreter, not by executing the path: the git
    # checkout just above rewrote tools/papaia-ctl from the target tree, and it
    # is not guaranteed to carry the execute bit (nor is the checkout guaranteed
    # to sit on an exec-permitting mount). This mirrors how the manager and every
    # migration invoke the script.
    exec "${BASH:-bash}" "$REPO_ROOT/tools/papaia-ctl" upgrade ${resume_flags[@]+"${resume_flags[@]}"}
}

# Phase 2, before the core stage: a first phase of this release began the run (stage
# state, R0, write lock). The first upgrade INTO this release runs the first phase of the
# installed one, which knows no stages: it took a restore point (unless it ran with
# --no-backup), stopped the stack and moved the checkout, but kept no state, took no write
# lock and checked no backup key. Take the run over here with the restore point it handed
# on; without one, stop before anything is migrated.
# $1 = from version, $2 = target version, $3 = restore point (may be empty), $4 = force flag
_upgrade_adopt() {
    local from="$1" target="$2" restore_point="$3" force="$4" kept
    if ! kept="$(py_cli upgrade-stage restore-point --target="$target" | tr -d '\r')"; then
        _upgrade_adopt_refused "$from" "$target" "another upgrade is unfinished"
    fi
    [ -n "$kept" ] && return 0
    if [ -z "$restore_point" ]; then
        error "The release you upgraded from took no restore point (it ran with --no-backup),"
        error "and $target runs its stages only with a restore point R0 to go back to."
        _upgrade_adopt_refused "$from" "$target" "no restore point"
    fi
    warn "The installed release ran the first phase of this upgrade: restore point"
    warn "$restore_point was taken, but there was no key check and no write lock before the"
    warn "checkout moved. $target takes the run over with R0 = $restore_point."
    local tmpdir check_file steps_file
    tmpdir="$(mktemp -d)"
    check_file="$tmpdir/addon-check.json"
    steps_file="$tmpdir/steps.json"
    # The checkout already is the target: its add-on check and suite matrix decide. No
    # module has a new checkout yet; each stays, or is blocked with --force.
    if ! _upgrade_addon_check "$REPO_ROOT" "$check_file" "$target"; then
        rm -rf "$tmpdir"
        _upgrade_adopt_refused "$from" "$target" "add-on check failed"
    fi
    local -a plan_flags=(--check-file="$check_file" --target="$target" \
        --target-core="$REPO_ROOT" --out="$steps_file")
    [ "$force" = "1" ] && plan_flags+=(--force)
    local plan_text line
    if ! plan_text="$(py_cli upgrade-stage plan ${plan_flags[@]+"${plan_flags[@]}"} | tr -d '\r')"; then
        rm -rf "$tmpdir"
        _upgrade_adopt_refused "$from" "$target" "stage plan refused"
    fi
    if ! py_cli upgrade-stage begin --from="$from" --to="$target" \
            --restore-point="$restore_point" --steps-file="$steps_file"; then
        rm -rf "$tmpdir"
        _upgrade_adopt_refused "$from" "$target" "stage state not written"
    fi
    rm -rf "$tmpdir"
    info "Write lock on: every module accepts reads only until the upgrade ends."
    info "Upgrade stages:"
    while IFS= read -r line; do
        [ -n "$line" ] && info "    $line"
    done <<< "$plan_text"
    local blocked
    blocked="$(py_cli upgrade-stage block | tr -d '\r')" || exit 3
    while IFS= read -r line; do
        [ -n "$line" ] && warn "$line is stopped and blocked until a version the target accepts is installed."
    done <<< "$blocked"
    return 0
}

# The run could not be taken over: nothing has been migrated and the configuration is
# still the one of $1, so the way back is the checkout and a start.
# $1 = from version, $2 = target version, $3 = reason for the log
_upgrade_adopt_refused() {
    local from="$1" target="$2"
    _upgrade_log "$from" "$target" failed "stage=handover reason=${3// /-}"
    error "Nothing has been migrated; the stack is stopped and $CONFIG_DIR is still at $from."
    error "To go back to $from:"
    _upgrade_stop_step "$from"
    error "    git -C $REPO_ROOT checkout v$from"
    _upgrade_runtime_step "$from"
    error "    papaia-ctl start --addons --config-dir=$CONFIG_DIR"
    if [ "${UPGRADE_IN_PROGRESS:-0}" = "1" ]; then
        error "    papaia-ctl start --addons --unlock --config-dir=$CONFIG_DIR  (distributed)"
    fi
    error "Then run 'papaia-ctl upgrade --version=$target' again: from $from on the upgrade"
    error "is staged, takes restore point R0 itself and checks the backup key first."
    exit 3
}

# The first upgrade from a core that pinned no release key: its first phase handed no
# anchor over, so the images of the target are checked against the target's own key.
# Name that key so the operator can compare it with the fingerprint published out of
# band (docs/compatibility.md). $1 = target version.
_upgrade_bootstrap_notice() {
    local trusted
    trusted="$(py_cli image-trust-anchor 2>/dev/null)" || return 0
    warn "The installed release pinned no release key, so $1 is checked against its own"
    warn "key $trusted. Compare this fingerprint with the one published for the release,"
    warn "obtained out of band, before you rely on the check."
}

# Whether the run in progress goes to version $1, its checkout is there and its core stage
# did not complete (`resume-check` prints CORE_DUE 1); silent either way.
_upgrade_core_due_for() {
    local out key value to="" due=0
    out="$(py_cli upgrade-stage resume-check 2>/dev/null | tr -d '\r')" || return 1
    while IFS=$'\t' read -r key value; do
        case "$key" in
            TO) to="$value" ;;
            CORE_DUE) [ "$value" = "1" ] && due=1 ;;
        esac
    done <<< "$out"
    [ "$due" -eq 1 ] && [ "$to" = "$1" ]
}

# `upgrade --resume` (or a retry that finds the target already stamped) for a run whose core
# stage did not complete after the checkout moved: the second phase runs again from this
# checkout. The migrations the ledger records are skipped, the configuration is applied
# again, the stack starts, and the module stages and the finish stage follow, under the
# run's write lock and restore point.
# $1 = from version, $2 = target version, $3 = restore point, $4 = force flag,
# $5 = 1 for a distributed installation, $6 = 1 for --insecure-images, $7 = stage selection
_upgrade_continue_core() {
    local from="$1" target="$2" restore_point="$3" force="$4" distributed="$5"
    local insecure_images="$6" selection="$7"
    info "The core stage of the upgrade to $target did not complete; running it again."
    # Migrations run with the stack stopped (tools/migrations/README.md), and a start since
    # the failure may have brought it up again. With none pending the stack is left running.
    local pending
    pending="$(py_cli upgrade-plan --from="$from" --to="$target" | tr -d '\r')" || pending="MIGRATION"
    if [[ "$pending" == *MIGRATION* ]]; then
        cmd_stop --clean-up --addons --config-dir="$CONFIG_DIR"
    fi
    _upgrade_apply "$from" "$target" "$restore_point" "$force" "$distributed" \
        "$insecure_images" "$selection" "$(date +%s)"
}

# The final start of stage 2 ended with status 4: the core runs on $1 and only add-ons did
# not start (`start` named them above). That does not hold the upgrade: the stages that
# follow run and the finish stage ends the write lock. The add-ons stay down, and a step
# that kept one from starting stays due (a module that may hold erased records does not
# start, see docs/lifecycle.md).
_UPGRADE_ADDONS_DOWN=0
# `<add-on>=<hash>` of the source and names confirmed for the add-on stages (ADR 0049).
UPGRADE_ACCEPT_NAMES=()
# The add-ons whose stage accepts the unlisted images of the new version (--resume only).
UPGRADE_ACCEPT_IMAGES=()
# The sha256 of the pairing list still to confirm before the start of the target, and the
# pairings _upgrade_pairings_read last read.
UPGRADE_APPROVE_PAIRINGS=""
UPGRADE_PAIRINGS_SUITE=""
UPGRADE_PAIRINGS_DIGEST=""
UPGRADE_PAIRINGS_NOTE=""
UPGRADE_PAIRINGS_OPEN=()
_upgrade_addons_down_warning() {
    _UPGRADE_ADDONS_DOWN=1
    warn "The core runs on $1; the add-on(s) named above did not start. The upgrade goes on."
    warn "They stay down: fix the cause, then run 'papaia-ctl addon start <name>' for each, or"
    warn "upgrade the add-on to a version that starts. A step still due for one stays due."
}

# Phase 2 — runs from the target release's checkout.
# $1 = from version, $2 = target version, $3 = restore point (may be empty),
# $4 = force flag, $5 = 1 for a distributed installation, $6 = 1 for --insecure-images,
# $7 = stage selection (may be empty), $8 = epoch the stack was stopped at
_upgrade_apply() {
    local from="$1" target="$2" restore_point="$3" force="$4" distributed="${5:-0}"
    local insecure_images="${6:-0}" selection="${7:-}" stopped_at="${8:-$(date +%s)}"
    local previous_tag="v$from"
    _UPGRADE_STAGE="core"

    info "Running $target's papaia-ctl from here on."

    if [ "$distributed" -eq 1 ]; then
        _upgrade_apply_distributed "$from" "$target" "$restore_point" "$force" "$insecure_images"
        _upgrade_core_done "$stopped_at"
        _upgrade_module_stages "$from" "$target" "$restore_point" "$selection" "$force" \
            "$insecure_images"
        return 0
    fi

    local plan_file
    plan_file="$(mktemp)"
    # tr -d '\r': see the note in cmd_upgrade — a CR would end up inside a
    # migration path and make the script unfindable.
    if ! py_cli upgrade-plan --from="$from" --to="$target" | tr -d '\r' > "$plan_file"; then
        rm -f "$plan_file"
        error "Could not determine the pending migrations."
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "nothing has been migrated yet — the stack is stopped" "stage=plan"
    fi

    local marker id version path kind
    local -a ids=() versions=() paths=() kinds=()
    while IFS=$'\t' read -r marker id version path kind; do
        [ "$marker" = "MIGRATION" ] || continue
        ids+=("$id"); versions+=("$version"); paths+=("$path"); kinds+=("$kind")
    done < "$plan_file"
    rm -f "$plan_file"

    if [ ${#ids[@]} -eq 0 ]; then
        info "No migrations to run."
    else
        info "Running ${#ids[@]} migration(s)..."
        local i
        for i in "${!ids[@]}"; do
            if ! _run_migration "${ids[$i]}" "${versions[$i]}" "${paths[$i]}" "${kinds[$i]}" \
                    "$from" "$target"; then
                error "Migration ${ids[$i]} failed. The upgrade stops here."
                _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
                    "the stack is stopped and $CONFIG_DIR is unchanged apart from the migrations that already ran" \
                    "stage=migration id=${ids[$i]}"
            fi
        done
    fi

    # The setup pass is what makes the bundle match the new release: it renames
    # and drops env keys, adds the keys of new .env.example entries, generates
    # the secrets behind them, re-stamps PAPAIA_VERSION and platform_version,
    # and re-renders every config file and override. --env-only keeps every
    # answered question (hosts, providers, profiles) exactly as it was.
    info "Applying $target's configuration to $CONFIG_DIR..."
    if ! cmd_setup --env-only --config-dir="$CONFIG_DIR"; then
        error "Could not apply $target's configuration."
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "every migration ran, but the configuration was not re-rendered — the stack is stopped" \
            "stage=render"
    fi
    _upgrade_confirm_pairings

    local -a start_flags=(--addons --config-dir="$CONFIG_DIR")
    [ "$force" = "1" ] && start_flags+=(--force)
    [ "$insecure_images" -eq 1 ] && start_flags+=(--insecure-images)
    info "Starting the stack..."
    # In a subshell: a start that ends with `exit` (a refused image check among others)
    # still reaches the failure report below. Status 4 is the one that leaves the core
    # running: only add-ons did not start (see _upgrade_addons_down_warning).
    local start_rc=0 log_detail=""
    ( cmd_start ${start_flags[@]+"${start_flags[@]}"} ) || start_rc=$?
    if [ "$start_rc" -eq 4 ]; then
        _upgrade_addons_down_warning "$target"
        log_detail=" addons_not_started=1"
    elif [ "$start_rc" -ne 0 ]; then
        error "The stack did not come up on $target."
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "every migration ran and the configuration is applied — only the start failed" \
            "stage=start"
    fi

    _upgrade_log "$from" "$target" ok \
        "migrations=${#ids[@]} restore_point=${restore_point:-none}${log_detail}"
    _upgrade_core_done "$stopped_at"
    success "core and manager at $target (stage 2)"
    _upgrade_module_stages "$from" "$target" "$restore_point" "$selection" "$force" \
        "$insecure_images"
}

# Stage 2 done. $1 = epoch the stack was stopped at: the stage's downtime.
_upgrade_core_done() {
    local seconds=$(( $(date +%s) - $1 ))
    [ "$seconds" -lt 0 ] && seconds=0
    py_cli upgrade-stage record --stage=core --result=ok --seconds="$seconds" || exit 3
}

# The run waits for the required actions change-verify just showed (ADR 0039): automatic
# ones against the migrations ledger, manual ones by their verify. The write lock stays on;
# `upgrade --resume` runs only the open verifies, then continues with stage $3.
_upgrade_awaiting() {
    warn "The upgrade is awaiting the required action(s) above before stage $3;"
    warn "the write lock stays on. Do their steps, then continue with:"
    warn "    papaia-ctl upgrade --resume"
    _upgrade_names_hint warn
    _upgrade_log "$1" "$2" awaiting_action "stage=$3"
}

# The confirmations for the add-on stages (ADR 0049) are not part of the state of a run: the
# command that continues it asks again, and without a terminal needs them repeated.
# $1 = the function that prints
_upgrade_names_hint() {
    [ "${#UPGRADE_ACCEPT_NAMES[@]}" -gt 0 ] || return 0
    local repeated="" item
    for item in ${UPGRADE_ACCEPT_NAMES[@]+"${UPGRADE_ACCEPT_NAMES[@]}"}; do
        repeated="$repeated --accept-names=$item"
    done
    "$1" "  (without a terminal add:$repeated)"
}

# Stages 3-8 of a run in progress: the module stages that are due (or the ones named in
# $4, in that order), then the finish stage, which ends the write lock.
# $1 from, $2 target, $3 restore point, $4 stage selection (may be empty), $5 force flag,
# $6 1 for --insecure-images
_upgrade_module_stages() {
    local from="$1" target="$2" restore_point="$3" selection="$4" force="${5:-0}"
    local insecure_images="${6:-0}"
    local -a sel=()
    [ -n "$selection" ] && sel+=(--stage="$selection")
    local steps
    steps="$(py_cli upgrade-stage steps ${sel[@]+"${sel[@]}"} | tr -d '\r')" || exit 2
    local tag stage addon action path started finish=0
    while IFS=$'\t' read -r -u 3 tag stage addon action path; do
        [ "$tag" = "STAGE" ] || continue
        if [ "$stage" = "finish" ]; then
            finish=1
            continue
        fi
        # The required actions of the stages that are over (ADR 0039): an open one keeps
        # the run awaiting_action under the write lock, before this stage.
        if ! py_cli change-verify --before-stage="$stage"; then
            _upgrade_awaiting "$from" "$target" "$stage"
            return 0
        fi
        _UPGRADE_STAGE="$stage"
        started=$SECONDS
        case "$action" in
            upgrade)
                info "Stage $stage: upgrading $addon from $path..."
                local -a flags=("$addon" --path="$path" --no-backup -y --config-dir="$CONFIG_DIR"
                    --withheld-ok)
                [ "$force" = "1" ] && flags+=(--force)
                [ "$insecure_images" = "1" ] && flags+=(--insecure-images)
                local accepted
                for accepted in ${UPGRADE_ACCEPT_NAMES[@]+"${UPGRADE_ACCEPT_NAMES[@]}"}; do
                    [ "${accepted%%=*}" != "$addon" ] || flags+=(--accept-names="${accepted#*=}")
                done
                for accepted in ${UPGRADE_ACCEPT_IMAGES[@]+"${UPGRADE_ACCEPT_IMAGES[@]}"}; do
                    [ "$accepted" != "$addon" ] || flags+=(--accept-unlisted-images)
                done
                # The restore point R0 covers the module; its own migrations run when the
                # new version starts. In a subshell, so a refusal that exits still lands here.
                local addon_rc=0
                ( cmd_addon_upgrade ${flags[@]+"${flags[@]}"} ) || addon_rc=$?
                if [ "$addon_rc" -ne 0 ]; then
                    error "Stage $stage: the upgrade of $addon did not complete."
                    # Exit 4: the new version needs a confirmation (ADR 0049).
                    if [ "$addon_rc" -eq 4 ]; then
                        error "Without a terminal, confirm with the hash shown above:"
                        error "    papaia-ctl upgrade --resume --accept-names=$addon=HASH --config-dir=$CONFIG_DIR"
                    fi
                    # Exit 2: a refusal, among them an image of the new version the bill of
                    # materials does not list (a stage 0 of an earlier release checked only
                    # the version that ran then).
                    if [ "$addon_rc" -eq 2 ] && [ "$insecure_images" != "1" ]; then
                        error "If images of the new version were refused as not listed (above) and you trust"
                        error "them, continue the upgrade with:"
                        error "    papaia-ctl upgrade --resume --accept-unlisted-images=$addon --config-dir=$CONFIG_DIR"
                    fi
                    _upgrade_failed "$from" "$target" "$restore_point" "v$from" \
                        "$addon did not complete its upgrade" "stage=$stage addon=$addon"
                fi
                py_cli upgrade-stage record --stage="$stage" --result=ok \
                    --seconds="$((SECONDS - started))" || exit 3
                ;;
            keep)
                info "Stage $stage: $addon stays at its version."
                py_cli upgrade-stage record --stage="$stage" --result=kept --seconds=0 || exit 3
                ;;
            block)
                warn "Stage $stage: $addon is blocked (stopped, its data untouched)."
                py_cli upgrade-stage record --stage="$stage" --result=blocked --seconds=0 || exit 3
                ;;
            *)
                py_cli upgrade-stage record --stage="$stage" --result=skipped --seconds=0 || exit 3
                ;;
        esac
    done 3<<< "$steps"
    if [ "$finish" -eq 0 ]; then
        warn "The write lock stays on until the remaining stages ran:"
        warn "    papaia-ctl upgrade --resume [--stage=NAME[,NAME]]"
        warn "  (with --identity=FILE when the upgrade has no rollback key)"
        _upgrade_names_hint warn
        return 0
    fi
    _UPGRADE_STAGE="finish"
    if ! py_cli change-verify --before-stage=finish; then
        _upgrade_awaiting "$from" "$target" finish
        return 0
    fi
    py_cli upgrade-stage finish || exit 3
    # The standard the operator's overlay and override files are compared with from now on.
    if declare -F _overlay_baseline_write >/dev/null; then _overlay_baseline_write; fi
    success "upgrade complete: $from → $target; the write lock is off."
    _upgrade_move_gateway "$from" "$force" "$insecure_images"
    if [ "$_UPGRADE_ADDONS_DOWN" -eq 1 ]; then
        warn "Not every add-on started on $target (see the start above): start them with"
        warn "'papaia-ctl addon start <name>' once the cause is fixed."
    fi
    # Actions that write through a module (after_lock): shown now that the lock is off.
    py_cli change-verify --after-finish || true
    info "Restore point taken before the upgrade: $restore_point"
    _upgrade_pairings_report
    # With ALERT_MAIL_TO set: how to start the timer that runs the checks (lib/sh/checks.sh).
    if declare -F _checks_timer_offer >/dev/null; then _checks_timer_offer; fi
    # The upgrade is complete; a move that did not end well still ends the run with its status.
    [ "${_UPGRADE_MOVE_STATUS:-0}" -eq 0 ] || return "$_UPGRADE_MOVE_STATUS"
}

# The model gateway of an installation from 1.16 moves to agentgateway once its upgrade is
# complete and LiteLLM answers (ADR 0057): at once when it leaves nothing behind, else on a
# yes. What stops it is named and LiteLLM keeps serving.
# Every step runs in a subshell with an errexit of its own: in a condition bash ignores
# `set -e`, and a step that fails inside `cmd_setup` or `cmd_start` would go on.
# $1 = version upgraded from, $2 = force flag, $3 = 1 for --insecure-images
_upgrade_move_gateway() {
    local from="$1" force="${2:-0}" insecure_images="${3:-0}" options rc=0
    _UPGRADE_MOVE_STATUS=0
    local -a ask=()
    if is_tty && [ -t 2 ]; then ask+=(--ask); fi
    options="$(py_cli model-gateway-move --from="$from" ${ask[@]+"${ask[@]}"} | tr -d '\r')" || rc=$?
    if [ "$rc" -ne 0 ]; then
        [ "$rc" -eq 10 ] || warn "The move to agentgateway could not be checked; LiteLLM keeps serving."
        return 0
    fi
    [ -n "$options" ] || return 0
    local -a move=()
    mapfile -t move <<< "$options"
    local -a start_flags=(--addons --config-dir="$CONFIG_DIR")
    [ "$force" = "1" ] && start_flags+=(--force)
    [ "$insecure_images" = "1" ] && start_flags+=(--insecure-images)
    # The settings from before the move: the way back takes the profile agentgateway out
    # again unless it ran already, which `setup --model-gateway=litellm` does not.
    local before started
    before="$(mktemp)"
    started="$before.started" # `start` makes it once the containers are up
    cat "$CONFIG_DIR/.env" > "$before"
    info "Moving the model gateway to agentgateway..."
    set +e
    ( set -e; cmd_setup -y ${move[@]+"${move[@]}"} --config-dir="$CONFIG_DIR" )
    rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
        # A `setup` that got past its checks has written more than the root .env: the
        # rest is made again from the settings from before.
        if [ "$(cat "$before")" != "$(cat "$CONFIG_DIR/.env")" ]; then
            cat "$before" > "$CONFIG_DIR/.env"
            set +e
            ( set -e; cmd_setup -y --model-gateway=litellm --config-dir="$CONFIG_DIR" )
            rc=$?
            set -e
            if [ "$rc" -ne 0 ]; then
                _UPGRADE_MOVE_STATUS=1
                error "Run 'papaia-ctl setup --model-gateway=litellm' before the next start."
            fi
        fi
        rm -f "$before"
        warn "The installation was not moved (see above); LiteLLM keeps serving."
        return 0
    fi
    set +e
    ( set -e; export PAPAIA_STARTED_MARKER="$started"; cmd_start ${start_flags[@]+"${start_flags[@]}"} )
    rc=$?
    set -e
    # Status 4: the core runs and only add-ons did not start, which `start` named.
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 4 ]; then
        rm -f "$before" "$started"
        success "agentgateway serves the models. Back: papaia-ctl setup --model-gateway=litellm, then start."
        return 0
    fi
    # The containers run: a step that failed after that is no reason to undo the move.
    if [ -e "$started" ]; then
        rm -f "$before" "$started"
        _UPGRADE_MOVE_STATUS=3
        error "The installation runs on agentgateway, but 'start' did not complete (see above)."
        error "Fix the cause and run: papaia-ctl start --addons. Back to LiteLLM:"
        error "papaia-ctl setup --model-gateway=litellm, then papaia-ctl start."
        return 0
    fi
    warn "The stack did not start on agentgateway; going back to LiteLLM."
    cat "$before" > "$CONFIG_DIR/.env"
    rm -f "$before"
    set +e
    (
        set -e
        cmd_setup -y --model-gateway=litellm --config-dir="$CONFIG_DIR"
        export PAPAIA_STARTED_MARKER="$started"
        cmd_start ${start_flags[@]+"${start_flags[@]}"}
    )
    rc=$?
    set -e
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 4 ]; then
        warn "LiteLLM serves again."
    elif [ -e "$started" ]; then
        _UPGRADE_MOVE_STATUS=3
        warn "LiteLLM serves again, but 'start' did not complete (see above); run 'papaia-ctl start'."
    else
        _UPGRADE_MOVE_STATUS=1
        error "LiteLLM did not come back. Run: papaia-ctl setup --model-gateway=litellm, then papaia-ctl start."
    fi
    rm -f "$started"
    return 0
}

# Phase 2 of a distributed installation: every node gets the target release, the
# migrations run where their data lives, then the configuration is re-rendered and the
# installation started in order. The lock is released at the very end.
_upgrade_apply_distributed() {
    local from="$1" target="$2" restore_point="$3" force="$4" insecure_images="${5:-0}"
    local previous_tag="v$from"
    UPGRADE_IN_PROGRESS=1
    info "Installing $target on every node and running the migrations..."
    if ! py_cli cluster-migrate --from="$from" --to="$target"; then
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "the installation is stopped on every node" "stage=migration"
    fi
    info "Applying $target's configuration to $CONFIG_DIR..."
    if ! cmd_setup --env-only --config-dir="$CONFIG_DIR"; then
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "every migration ran, but the configuration was not re-rendered — every node is stopped" \
            "stage=render"
    fi
    _upgrade_confirm_pairings
    local -a start_flags=(--addons --config-dir="$CONFIG_DIR")
    [ "$force" = "1" ] && start_flags+=(--force)
    [ "$insecure_images" -eq 1 ] && start_flags+=(--insecure-images)
    info "Starting every node..."
    if ! ( cmd_start ${start_flags[@]+"${start_flags[@]}"} ); then
        # Every node runs $target now; only the start is missing, so nothing to lock.
        py_cli cluster-lock --clear
        UPGRADE_IN_PROGRESS=0
        _upgrade_failed "$from" "$target" "$restore_point" "$previous_tag" \
            "every migration ran and the configuration is applied — only the start failed" \
            "stage=start"
    fi
    py_cli cluster-lock --clear
    UPGRADE_IN_PROGRESS=0
    _upgrade_log "$from" "$target" ok "restore_point=${restore_point:-none} distributed=1"
    success "core and manager at $target on every node (stage 2)"
}

# Abort the upgrade with the exact commands needed to get back. No automatic
# rollback: a rollback that fails after a migration failed leaves an
# installation nobody can reason about, and the operator may well prefer to fix
# the cause and re-run — the ledger makes that safe.
# $1 from, $2 target, $3 restore point, $4 previous tag, $5 one-line description
# of the state the installation is in, rest = log details
_upgrade_failed() {
    local from="$1" target="$2" restore_point="$3" previous_tag="$4" situation="$5"
    shift 5
    _upgrade_log "$from" "$target" failed "$*"
    py_cli upgrade-stage record --stage="${_UPGRADE_STAGE:-core}" --result=failed \
        >/dev/null 2>&1 || true
    error ""
    error "The checkout is on v$target and $situation."
    error "The write lock stays on: every module accepts reads only, so going back loses no data."
    error ""
    if [ -n "$restore_point" ] && [ "${UPGRADE_IN_PROGRESS:-0}" != "1" ]; then
        error "To go back to $from in one command:"
        error "    papaia-ctl rollback -y --config-dir=$CONFIG_DIR"
        error "or step by step."
    fi
    error "To go back to $from:"
    _upgrade_stop_step "$from"
    error "    git -C $REPO_ROOT checkout $previous_tag"
    _upgrade_runtime_step "$from"
    if [ -n "$restore_point" ]; then
        error "    papaia-ctl restore --restore-point=$restore_point --config-dir=$CONFIG_DIR"
        error "    papaia-ctl upgrade --release-lock -y --config-dir=$CONFIG_DIR"
    elif [ "${UPGRADE_IN_PROGRESS:-0}" = "1" ]; then
        error "    papaia-ctl start --addons --unlock --config-dir=$CONFIG_DIR"
        error "  (no restore point was created — the upgrade ran with --no-backup; --unlock"
        error "  releases the upgrade lock and puts $from back on every node)"
    else
        error "    papaia-ctl start --addons --config-dir=$CONFIG_DIR"
        error "  (no restore point was created — the upgrade ran with --no-backup)"
    fi
    if [ "${UPGRADE_IN_PROGRESS:-0}" = "1" ]; then
        # The other nodes: each one is put back on $from by the restore above, which
        # installs the controller's release on any node that runs another one.
        local node
        while IFS= read -r node; do
            node="${node%$'\r'}"
            [ -z "$node" ] && continue
            error "  node $node: gets $from again with the restore, or on its own with"
            error "    papaia-ctl node sync $node --checkout --config-dir=$CONFIG_DIR"
        done < <(py_cli node-list --json 2>/dev/null \
            | "$PYTHON_BIN" -I -c 'import json,sys; [print(r["name"]) for r in json.load(sys.stdin) if not r["controller"]]' 2>/dev/null || true)
        error "  The upgrade lock stays until 'upgrade' finishes or the restore puts the"
        error "  configuration back."
    fi
    error ""
    if [ "${_UPGRADE_STAGE:-core}" = "core" ]; then
        # The checkout is on the target and the target's configuration may be applied
        # already, so `upgrade --version=$target` would not know where to go on: `--resume`
        # runs the core stage again from the checkout.
        error "To continue after fixing the cause, run 'papaia-ctl upgrade --resume"
        error "--config-dir=$CONFIG_DIR': migrations that already succeeded are recorded and"
        error "skipped, and restore point $restore_point is kept."
        error "  (with --identity=FILE when the upgrade has no rollback key)"
    else
        error "To continue after fixing the cause:"
        error "    papaia-ctl upgrade --resume --config-dir=$CONFIG_DIR"
        error "  (with --identity=FILE when the upgrade has no rollback key)"
    fi
    _upgrade_names_hint error
    [ -z "$UPGRADE_APPROVE_PAIRINGS" ] ||
        error "  (the pairings are not confirmed yet: add --approve-pairings=$UPGRADE_APPROVE_PAIRINGS)"
    exit 3
}

# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl rollback: back to restore point R0 of the last upgrade in one command
# (lib/upgrade_stages.py, lib/rollback_key.py). Like `upgrade` it runs in two phases,
# split by the checkout:
#
#   phase 1 (this release)   the run and R0 from the upgrade state, the key (the run's
#                            rollback key, or --identity), the check that the key opens
#                            every archive of R0, the confirmation, the teardown of core
#                            and add-ons (never a volume), `git checkout v<from>`, and
#                            only then the volumes that release does not know
#   phase 2 (from release)   `restore --restart-clean` of R0 (erasure journals and the
#                            post-restore step run before the add-ons start), the run
#                            ends, the write lock and the rollback key go, `doctor`
#
# The key reaches phase 2 on standard input only, never as a file, argument or variable
# of the environment.
#
# The teardown belongs to phase 1: the release the rollback goes back to does not know the
# services this one added, nor, after the restore, the add-ons installed since. The network of
# such an add-on stayed while the core of this release was attached to it; with
# PAPAIA_SUBNET_POOL the `start` of <from> then refused over it, before it removes containers of
# profiles that are off. Without a pool, or without such an add-on, a rollback went through.
#
# Its volumes are the other half: `restore --restart-clean` of <from> deletes the ones its
# Compose files declare, and of an add-on the ones Compose made itself. The rest is worked out
# and named before the confirmation, and deleted once the checkout has moved, so until then
# "stay on this release" keeps its data.
# ─────────────────────────────────────────────────────────────────────────

# The volumes of the core that neither restore point $3 nor the release at commit $2 knows
# (lib/rollback_scope.py): `DROP<TAB>name` or `KEEP<TAB>name` per line. $1 = the project of
# the core. Fails when that cannot be told: that is never "none".
_rollback_new_volumes() {
    local project="$1" commit="$2" point="$3" label="com.docker.compose" listing
    listing="$(docker volume ls --filter "label=$label.project=$project" \
        --format "{{.Name}}"$'\t'"{{.Label \"$label.project\"}}"$'\t'"{{.Label \"$label.volume\"}}"$'\t'"{{.Label \"de.fidonis.erasure.volume\"}}" \
        < /dev/null)" || return 1
    printf '%s\n' "$listing" | py_cli upgrade-stage rollback-volumes \
        --restore-point="$point" --from-commit="$commit" | tr -d '\r'
}

# The volumes of the active add-ons restore point $1 does not hold (lib/rollback_scope.py):
# `DROP|KEEP|JOURNAL|UNKNOWN<TAB>add-on<TAB>volume<TAB>detail` per line. Fails when that
# cannot be told: that is never "none".
_rollback_addon_volumes() {
    local listing
    listing="$(docker volume ls --format "{{.Label \"com.docker.compose.project\"}}"$'\t'"{{.Name}}" \
        < /dev/null)" || return 1
    printf '%s\n' "$listing" | py_cli upgrade-stage rollback-addon-volumes \
        --restore-point="$1" | tr -d '\r'
}

# Delete the named volumes $2..., each by its exact name and only while its label still names
# project $1, or while it still has no such label when $1 is empty. Runs after the checkout
# has moved, so nothing here may call py_cli. A volume that stays is named with the command
# that removes it; the rollback goes on, since the release gone back to does not use it.
_rollback_drop_volumes() {
    local project="$1" name owner
    shift
    for name in "$@"; do
        if ! owner="$(docker volume inspect \
                --format '{{index .Labels "com.docker.compose.project"}}' "$name" < /dev/null)"; then
            warn "Volume $name was not deleted: Docker does not show it (reason above). If it is"
            warn "still there, delete it with: docker volume rm $name"
        elif [ "${owner//$'\r'/}" != "$project" ]; then
            if [ -n "$project" ]; then
                warn "Volume $name was not deleted: it does not belong to project $project any more."
            else
                warn "Volume $name was not deleted: it belongs to project ${owner//$'\r'/} by now."
            fi
        elif docker volume rm "$name" < /dev/null > /dev/null; then
            info "Deleted volume $name."
        else
            warn "Volume $name was not deleted (reason above) and keeps its data. Delete it with:"
            warn "    docker volume rm $name"
        fi
    done
}

# How to go on after a rollback that stopped with the stack down and the checkout unmoved.
# $1 = the release of the checkout, $2 = when the upgrade finished, "-" when it did not.
_rollback_ways_on() {
    local to="$1" finished="$2"
    error "The checkout is still at $to, the stack is down and no volume was deleted. Fix the"
    error "reason above, then run the same 'papaia-ctl rollback' again: it repeats every step."
    if [ "$finished" != "-" ]; then
        error "To stay on $to instead: papaia-ctl start --addons --config-dir=$CONFIG_DIR"
    elif _upgrade_core_due_for "$to"; then
        error "To go on with the upgrade instead: papaia-ctl upgrade --resume --config-dir=$CONFIG_DIR"
    else
        error "To go on with the upgrade instead: papaia-ctl start --addons --config-dir=$CONFIG_DIR,"
        error "then papaia-ctl upgrade --resume --config-dir=$CONFIG_DIR"
    fi
}

# Take the installation down with the files of the running release, before the checkout moves:
# the containers and networks of the core and of its active add-ons, never a volume.
#
# `stop --clean-up --addons` does it in order. It may miss services (leftovers of an
# interrupted upgrade) or fail (a configuration that does not resolve),
# and its status proves neither. So what counts is what Docker still lists for exactly the
# projects of this installation: that is stopped and removed by id.
# - A container that stays stops the rollback, and so does a network of an add-on R0 does not
#   hold: the release gone back to would run into both.
# - A network of the core or of an add-on R0 holds, kept by a container of somebody else, is
#   named and left: the release gone back to uses it again. Such a container is never touched.
# - Of an add-on removed before only the networks go, and only while its project has no
#   container, not even a stopped one: `addon stop --clean-up` leaves a network the core is
#   attached to. Otherwise the project may be somebody else's by now; it is named and left.
# $1 = from, $2 = to, $3 = when the upgrade finished or "-", $4 = R0,
# $5 = the lines of `upgrade-stage rollback-scope`.
_rollback_teardown() {
    local from="$1" to="$2" finished="$3" point="$4" scope="$5"
    local kind name project held core="" rows id names holders attempt i
    local -a projects=() holds=() ids=() left=() kept=()
    while IFS=$'\t' read -r kind name project held; do
        [ -n "$project" ] || continue
        [ "$kind" != "CORE" ] || core="$project"
        projects+=("$project")
        holds+=("$held")
    done <<< "$scope"
    # Docker answers for every project, or nothing is touched.
    for project in ${projects[@]+"${projects[@]}"}; do
        if ! _project_listing container "$project" > /dev/null; then
            error "Docker does not list the containers of this installation (project $project);"
            error "nothing was changed."
            exit 3
        fi
    done
    if ! py_cli upgrade-stage rollback-env --restore-point="$point"; then
        error "src/.env cannot be written, and the restore needs it. Nothing was changed."
        exit 3
    fi

    info "Stopping and removing the containers and networks of $to (volumes are kept)..."
    # In a subshell: `stop` ends the shell on a configuration it cannot use. With the project
    # in the environment Compose never falls back to the name of the folder src/.
    local rc=0
    ( export COMPOSE_PROJECT_NAME="$core"
      cmd_stop --clean-up --addons --config-dir="$CONFIG_DIR" ) < /dev/null || rc=$?
    [ "$rc" -eq 0 ] || warn "'stop' did not finish (status $rc); what it left is removed one by one."

    for i in "${!projects[@]}"; do
        project="${projects[$i]}"
        [ "${holds[$i]}" != "-" ] || continue
        for attempt in 1 2 3; do
            rows="$(_project_listing container "$project")" || break
            [ -n "$rows" ] || break
            ids=(); names=""
            while IFS=$'\t' read -r id name; do
                ids+=("$id")
                names="${names:+$names }$name"
            done <<< "$rows"
            if [ "$attempt" -eq 1 ]; then
                info "Removing the containers left of project $project: $names"
            else
                sleep 1
            fi
            # Stopped first, so a database ends in order. `rm` without --volumes.
            docker stop ${ids[@]+"${ids[@]}"} < /dev/null > /dev/null || true
            docker rm --force ${ids[@]+"${ids[@]}"} < /dev/null > /dev/null || true
        done
        if ! rows="$(_project_listing container "$project")"; then
            left+=("the containers of project $project: Docker did not list them")
            continue
        fi
        [ -n "$rows" ] || continue
        while IFS=$'\t' read -r id name; do
            left+=("container $name of project $project (docker rm --force $id)")
        done <<< "$rows"
    done

    # Only when every container is gone: the core is attached to networks of its add-ons.
    if [ "${#left[@]}" -eq 0 ]; then
        for i in "${!projects[@]}"; do
            project="${projects[$i]}"
            if ! rows="$(_project_listing network "$project")"; then
                left+=("the networks of project $project: Docker did not list them")
                continue
            fi
            [ -n "$rows" ] || continue
            if [ "${holds[$i]}" = "-" ]; then
                # `network rm` would take a network that only stopped containers use.
                holders="$(_project_listing container "$project" | cut -f2 | paste -sd ' ' -)" \
                    || holders="containers Docker did not list"
                if [ -n "$holders" ]; then
                    while IFS=$'\t' read -r id name; do
                        kept+=("$name of the removed add-on project $project stays: the project has containers ($holders). With PAPAIA_SUBNET_POOL the start of $from may refuse over it; if they are not needed, remove them and then the network: docker network rm $name")
                    done <<< "$rows"
                    continue
                fi
            fi
            _remove_networks "$project" "$rows"
            while IFS=$'\t' read -r name holders; do
                [ -n "$name" ] || continue
                if [ "${holds[$i]}" = "1" ]; then
                    kept+=("$name${holders:+, used by $holders}: it could not be removed and stays; $from uses it again.")
                elif [ "${holds[$i]}" = "-" ]; then
                    kept+=("$name of the removed add-on project $project${holders:+, used by $holders}: it could not be removed and stays. With PAPAIA_SUBNET_POOL the start of $from may refuse over it; then remove it with: docker network rm $name")
                else
                    left+=("network $name of project $project${holders:+, used by $holders} (docker network disconnect $name <container>)")
                fi
            done <<< "$_NETWORKS_LEFT"
        done
    fi
    local item
    for item in ${kept[@]+"${kept[@]}"}; do
        warn "Network $item"
    done
    [ "${#left[@]}" -gt 0 ] || return 0
    error "The rollback stopped before the checkout moved. Still there:"
    for item in ${left[@]+"${left[@]}"}; do
        error "  $item"
    done
    _rollback_ways_on "$to" "$finished"
    _upgrade_log "$to" "$from" failed "stage=rollback-teardown restore_point=$point"
    exit 3
}

# The erasure probe at the end of the restore is the one of the release gone back to. It fails
# for a journal at the target whose module that release does not know (lib/host_restore.py),
# and `rollback` ends there with exit 3, its last line asking for another restore. That
# release cannot be changed any more, so it is told here what to expect and what to do.
# $1 = that release, $2 = its commit, $3 = R0, $4 = when the upgrade finished ("-": it did not).
_rollback_journal_warning() {
    local from="$1" commit="$2" point="$3" finished="$4" rows names next="doctor"
    if ! rows="$(py_cli upgrade-stage rollback-journals --restore-point="$point" \
            --from-commit="$commit" | tr -d '\r')"; then
        warn "Whether $from can apply every erasure journal cannot be told (reason above). If this"
        warn "command ends with 'erasure probe failed', docs/de/wiederherstellung.md of this"
        warn "release, 'Löschprobe nach einem Rückweg', says how to go on. Keep a copy."
        return 0
    fi
    names="$(awk -F'\t' '$1 == "JOURNAL" { printf "%s%s (%s)", s, $2, $3; s = ", " }' <<< "$rows")"
    [ -n "$names" ] || return 0
    [ "$finished" != "-" ] || next="upgrade --release-lock -y"
    warn "Release $from does not know these erasure journals, which have entries since $point:"
    warn "    $names"
    warn "What was deleted there is back afterwards, and this command may end with exit code 3 and"
    warn "'erasure probe failed'. That is expected. Do not run 'restore', 'rollback' or"
    warn "'recover-snapshot' after it, but"
    warn "    papaia-ctl $next --config-dir=$CONFIG_DIR"
    warn "and delete again what must stay deleted. Keep a copy of docs/de/wiederherstellung.md,"
    warn "'Löschprobe nach einem Rückweg': the one of $from does not have it."
}

cmd_rollback() {
    local config_dir="$DEFAULT_CONFIG_DIR" restore_point="" identity="" assume_yes=0
    local accept_loss=0 insecure_images=0 resume_id="" resume_point=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --restore-point=*) restore_point="${1#*=}" ;;
            --identity=*)
                identity="${1#*=}"
                if [ -z "$identity" ]; then
                    error "--identity needs a key file or - (the key on standard input)."
                    exit 2
                fi
                ;;
            --accept-data-loss) accept_loss=1 ;;
            --insecure-images) insecure_images=1 ;;
            -y|--yes) assume_yes=1 ;;
            --resume-upgrade-id=*) resume_id="${1#*=}" ;;
            --resume-restore-point=*) resume_point="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for rollback: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "'rollback' is not available for a distributed installation; go back with the"
        error "steps 'upgrade' printed (checkout, restore, upgrade --release-lock)."
        exit 2
    fi
    if [ -n "$resume_id" ]; then
        _rollback_apply "$resume_id" "$resume_point" "$insecure_images" "$assume_yes" \
            "$accept_loss"
        return 0
    fi
    if [ "$identity" = "-" ] && [ "$assume_yes" -eq 0 ]; then
        error "--identity=- reads the key from standard input, which then cannot answer"
        error "the confirmation. Add -y to confirm the rollback, or pass --identity=FILE."
        exit 2
    fi
    _upgrade_correlation
    py_cli rollback-key sweep || true

    local plan key value id="" from="" to="" point="" finished="" finished_at="" has_key=0
    local -a plan_flags=()
    [ -n "$restore_point" ] && plan_flags+=(--restore-point="$restore_point")
    plan="$(py_cli upgrade-stage rollback-plan ${plan_flags[@]+"${plan_flags[@]}"} \
        | tr -d '\r')" || exit 2
    while IFS=$'\t' read -r key value; do
        case "$key" in
            ID) id="$value" ;;
            FROM) from="$value" ;;
            TO) to="$value" ;;
            RESTORE_POINT) point="$value" ;;
            FINISHED) finished="$value" ;;
            FINISHED_AT) finished_at="$value" ;;
            ROLLBACK_KEY) has_key="$value" ;;
        esac
    done <<< "$plan"

    local commit
    if ! commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "v$from^{commit}")" ||
            [ -z "$commit" ]; then
        error "The release tag v$from is not in $REPO_ROOT; nothing was changed."
        exit 2
    fi
    # Phase 2 runs the papaia-ctl of $from; a release without the command cannot finish it.
    # Captured first: under pipefail an early `grep -q` lets `git show` die of SIGPIPE on a
    # busy host, and a valid rollback would be refused.
    local from_script="" show_rc=0
    from_script="$(git -C "$REPO_ROOT" show "$commit:tools/lib/sh/upgrade.sh" 2>&1)" ||
        show_rc=$?
    if [ "$show_rc" -ne 0 ]; then
        error "Cannot read tools/lib/sh/upgrade.sh of release $from ($commit):"
        printf '%s\n' "$from_script" | sed 's/^/    git: /' >&2
        error "Go back step by step (nothing was changed):"
        _upgrade_stop_step "$from"
        error "    git -C $REPO_ROOT checkout v$from"
        _upgrade_runtime_step "$from"
        error "    papaia-ctl restore --restore-point=$point --restart-clean --config-dir=$CONFIG_DIR"
        exit 2
    fi
    if ! grep -q '^cmd_rollback()' <<< "$from_script"; then
        error "Release $from has no 'rollback' command. Go back step by step (nothing was changed):"
        _upgrade_stop_step "$from"
        error "    git -C $REPO_ROOT checkout v$from"
        _upgrade_runtime_step "$from"
        error "    papaia-ctl restore --restore-point=$point --restart-clean --config-dir=$CONFIG_DIR"
        exit 2
    fi
    if [ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no)" ]; then
        error "The checkout has uncommitted changes to tracked files; the rollback has to move"
        error "it to v$from. Commit, stash or discard them first. Nothing was changed."
        exit 2
    fi

    # The key, checked against every archive of R0 before anything changes.
    local key_text=""
    if [ -n "$identity" ]; then
        key_text="$(py_cli backup-identities --identity="$identity")" || exit 2
    elif [ "$has_key" = "1" ]; then
        key_text="$(py_cli rollback-key identity --upgrade-id="$id")" || exit 2
        info "Using the rollback key of the upgrade to $to; no operator key is needed."
    else
        error "There is no rollback key for the upgrade to $to any more (its window ended or"
        error "it was deleted). Pass the backup key of a recipient: --identity=FILE, or"
        error "--identity=- together with -y. Nothing was changed."
        exit 2
    fi
    if ! printf '%s\n' "$key_text" | py_cli restore-resolve --restore-point="$point" --identity=- \
            >/dev/null; then
        error "Restore point $point cannot be restored with this key and checkout (reason above); nothing was changed."
        exit 2
    fi

    # What belongs to this installation, told before anything is asked or taken down.
    local scope unheld=""
    if ! scope="$(py_cli upgrade-stage rollback-scope --restore-point="$point" | tr -d '\r')"; then
        error "What the rollback has to take down cannot be told (reason above); nothing was changed."
        exit 2
    fi
    # The teardown removes every container of these projects.
    local owned
    while IFS= read -r owned; do
        [ -z "$owned" ] || _addon_require_own "$owned" || exit 2
    done < <(awk -F'\t' '$1 == "ADDON" { print $2 }' <<< "$scope")
    unheld="$(awk -F'\t' '$1 == "ADDON" && $4 == "0" { print $2 }' <<< "$scope" | paste -sd ' ' -)"
    # The restore of $from deletes the volumes $from declares; what only $to knows is deleted
    # here, after the checkout. Worked out now: afterwards the checkout is the one of $from.
    local core volumes="" volumes_known=1 kept_volumes name
    local -a new_volumes=()
    core="$(awk -F'\t' '$1 == "CORE" { print $3 }' <<< "$scope")"
    if ! volumes="$(_rollback_new_volumes "$core" "$commit" "$point")"; then
        volumes_known=0
        volumes=""
    fi
    while IFS=$'\t' read -r key name; do
        [ "$key" != "DROP" ] || new_volumes+=("$name")
    done <<< "$volumes"
    kept_volumes="$(awk -F'\t' '$1 == "KEEP" { print $2 }' <<< "$volumes" | paste -sd ' ' -)"
    # The volumes of the add-ons the restore point does not hold. The restore of $from may leave
    # those without the labels of Compose, which an earlier restore made (Fidonis/papaia#1076).
    # `addon_drop` and `addon_label` belong together: a volume and the project of its label.
    local addon_rows="" addon_known=1 addon detail spares=0
    local -a addon_drop=() addon_label=() addon_kept=()
    # Releases before 1.15.0 have no such function: they delete an add-on's own copy of its
    # erasure journal with its other volumes, unless it lacks the labels.
    ! git -C "$REPO_ROOT" grep -q '^_restore_teardown_addons_clean()' "$commit" \
        -- tools/lib/sh/backup.sh || spares=1
    if [ -n "$unheld" ] && ! addon_rows="$(_rollback_addon_volumes "$point")"; then
        addon_known=0
        addon_rows=""
    fi
    while IFS=$'\t' read -r key addon name detail; do
        case "$key" in
            DROP) addon_drop+=("$name"); addon_label+=("$detail") ;;
            KEEP) addon_kept+=("$name ($addon): $detail") ;;
            JOURNAL)
                if [ "$spares" -eq 1 ] || [ -z "$detail" ]; then
                    kept_volumes="${kept_volumes:+$kept_volumes }$name"
                fi ;;
            UNKNOWN) addon_kept+=("every volume of $addon: $detail") ;;
        esac
    done <<< "$addon_rows"

    warn "Rollback of the upgrade $from → $to: the containers and networks of $to are removed,"
    warn "the checkout goes back to v$from, restore point $point is restored with"
    warn "--restart-clean (named volumes are deleted first) and the stack starts again."
    if [ -n "$unheld" ]; then
        warn "The restore point does not hold these add-ons, and nothing brings them back:"
        warn "    $unheld"
        warn "They are not installed afterwards, and their data is deleted for good."
        if [ "${#addon_drop[@]}" -gt 0 ]; then
            warn "Their volumes:"
            for name in ${addon_drop[@]+"${addon_drop[@]}"}; do
                warn "    $name"
            done
        fi
        if [ "${#addon_kept[@]}" -gt 0 ]; then
            warn "These are not deleted here and may keep their data. After the rollback, look with"
            warn "'docker volume ls' and delete what you do not need with 'docker volume rm <name>':"
            for name in ${addon_kept[@]+"${addon_kept[@]}"}; do
                warn "    $name"
            done
        fi
        if [ "$addon_known" -eq 0 ]; then
            warn "Which volumes they have cannot be told (reason above); some may stay with their"
            warn "data. After the rollback, look with 'docker volume ls' for names that begin with"
            warn "the name of one of these add-ons and '_', and delete them with"
            warn "'docker volume rm <name>'."
        fi
    fi
    if [ "${#new_volumes[@]}" -gt 0 ]; then
        warn "Neither the restore point nor $from knows these volumes, so their data is deleted for good:"
        for name in ${new_volumes[@]+"${new_volumes[@]}"}; do
            warn "    $name"
        done
    fi
    if [ -n "$kept_volumes" ]; then
        warn "Kept, a module's own copy of its erasure journal: $kept_volumes"
    fi
    if [ "$volumes_known" -eq 0 ]; then
        warn "Which volumes only $to knows cannot be told (reason above); they stay with their data."
        warn "After the rollback list the volumes of this installation and delete the ones $from does"
        warn "not use with 'docker volume rm <name>':"
        warn "    docker volume ls --filter label=com.docker.compose.project=$core"
        warn "Keep ${core}_work-erasure: it is the workplace's own copy of its erasure journal."
    fi
    # Without a journal at the target nothing applies the add-ons' own deletions again: their
    # local copies go with the volumes (lib/erasure_targetless.py). A release that has the
    # function looked for here keeps the copy an add-on names.
    if [ -n "$(py_cli active-addons 2>/dev/null)" ] \
            && [ "$(py_cli erasure-journal-kept | tr -d '\r')" = "no" ]; then
        local lost
        if git -C "$REPO_ROOT" grep -q '^_restore_teardown_addons_clean()' \
                "$commit" -- tools/lib/sh/backup.sh; then
            lost="$(py_cli erasure-volumes --unnamed | tr -d '\r' | paste -sd ' ' -)"
            if [ -n "$lost" ]; then
                warn "What was deleted since $point in these add-ons themselves is back afterwards"
                warn "and has to be deleted there again (docs/lifecycle.md): $lost"
            fi
        else
            warn "What was deleted in the add-ons themselves since $point is back afterwards and"
            warn "has to be deleted there again (docs/lifecycle.md)."
        fi
    fi
    # The erasure journal of the workplace (lib/core_journal.py): a release that cannot apply
    # it brings back what was deleted or erased there.
    local work_compose="" work_replays=0 work_lost=""
    git -C "$REPO_ROOT" grep -q '^_core_journal_before_up()' "$commit" -- tools/lib/sh/lifecycle.sh \
        && work_replays=1
    work_compose="$(git -C "$REPO_ROOT" show "$commit:src/infra/work/docker-compose.yml" 2>/dev/null)" \
        || work_compose=""
    work_lost="$(printf '%s\n' "$work_compose" \
        | py_cli core-journal-rollback-check --replays="$work_replays" | tr -d '\r')" \
        || work_lost="Whether release $from applies the erasure journal of the workplace cannot be told."
    [ -z "$work_lost" ] || warn "$work_lost"
    _rollback_journal_warning "$from" "$commit" "$point" "$finished"
    # With an empty volume papaia-lifecycle applies the whole erasure journal of the accounts
    # again (docs/de/wiederherstellung.md). No release up to this one prevents that; one that
    # does has the function looked for here.
    local lifecycle_on=0
    ! grep -qE '^COMPOSE_PROFILES=(.*[,"])?lifecycle([,"].*)?[[:space:]]*$' "$CONFIG_DIR/.env" \
        2>/dev/null || lifecycle_on=1
    if [ "$lifecycle_on" -eq 1 ] && ! git -C "$REPO_ROOT" grep -q '^_restore_seed_startgate()' \
            "$commit" -- tools/lib/sh/backup.sh; then
        warn "Release $from then deactivates every account whose password or role ever changed,"
        warn "often all administrators. List the active accounts first and keep a copy of"
        warn "docs/de/wiederherstellung.md, 'Konten nach dem Rückweg freigeben'."
    fi
    # The start gate replays the erasure journal once after the restore. A release without the
    # function looked for here does not record that raise of the generation as the restore's
    # own, and its doctor takes it for a returned snapshot.
    if [ "$lifecycle_on" -eq 1 ] && ! git -C "$REPO_ROOT" grep -q '^_startgate_expect_replay()' \
            "$commit" -- tools/lib/sh/backup.sh; then
        warn "The doctor of $from may then warn under state_epoch that a returned snapshot is not"
        warn "finished. Do not run 'papaia-ctl recover-snapshot' for that warning, unless a"
        warn "snapshot of the VM or of a volume really came back: it can leave add-ons stopped."
    fi
    if [ "$finished" != "-" ] && [ "$accept_loss" -eq 0 ]; then
        warn "The upgrade finished at $finished_at and the installation accepted writes since"
        warn "then. They are lost: the installation goes back to the state before the upgrade."
        if [ "$assume_yes" -eq 0 ] && is_tty; then
            local answer=""
            read -r -p "Type 'ja' to accept the loss of these writes: " answer
            if [ "$answer" != "ja" ] && [ "$answer" != "yes" ]; then
                error "Aborted; nothing was changed."
                exit 3
            fi
        else
            error "Confirm the loss with --accept-data-loss (-y does not). Nothing was changed."
            exit 2
        fi
    fi
    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to roll back without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        if ! confirm "Roll back to $from?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    _rollback_teardown "$from" "$to" "$finished" "$point" "$scope"

    info "Moving the checkout back to v$from..."
    if ! git -C "$REPO_ROOT" checkout --detach --quiet "$commit"; then
        error "Could not check out v$from (reason above)."
        _rollback_ways_on "$to" "$finished"
        _upgrade_log "$to" "$from" failed "stage=rollback-checkout restore_point=$point"
        exit 3
    fi
    _upgrade_log "$to" "$from" rollback "restore_point=$point"
    _rollback_drop_volumes "$core" ${new_volumes[@]+"${new_volumes[@]}"}
    local i
    for i in "${!addon_drop[@]}"; do
        _rollback_drop_volumes "${addon_label[$i]}" "${addon_drop[$i]}"
    done
    # Confirmed above; the second phase checks the run, R0 and the data-loss answer again.
    local -a flags=(--config-dir="$CONFIG_DIR" --resume-upgrade-id="$id"
        --resume-restore-point="$point" -y)
    [ "$finished" != "-" ] && flags+=(--accept-data-loss)
    [ "$insecure_images" -eq 1 ] && flags+=(--insecure-images)
    # The papaia-ctl of $from, through the interpreter (see the handoff in cmd_upgrade);
    # the key travels on standard input.
    exec "${BASH:-bash}" "$REPO_ROOT/tools/papaia-ctl" rollback ${flags[@]+"${flags[@]}"} \
        < <(printf '%s\n' "$key_text")
}

# Phase 2 of `rollback`, from the release the upgrade started from. The key is on
# standard input. $1 upgrade id, $2 restore point R0, $3 1 for --insecure-images,
# $4 1 for -y, $5 1 for --accept-data-loss
#
# Reachable from the command line as well, so it never trusts phase 1: the point must be
# R0 of the recorded run with this id, and a finished upgrade needs the loss of its
# writes confirmed, before anything is restored.
_rollback_apply() {
    local id="$1" point="$2" insecure_images="${3:-0}" assume_yes="${4:-0}" accept_loss="${5:-0}"
    if [ -z "$point" ]; then
        error "--resume-upgrade-id needs --resume-restore-point; both are set by 'rollback'."
        exit 2
    fi
    _upgrade_correlation
    local plan key value plan_id="" finished="" finished_at=""
    plan="$(py_cli upgrade-stage rollback-plan --restore-point="$point" | tr -d '\r')" || exit 2
    while IFS=$'\t' read -r key value; do
        case "$key" in
            ID) plan_id="$value" ;;
            FINISHED) finished="$value" ;;
            FINISHED_AT) finished_at="$value" ;;
        esac
    done <<< "$plan"
    if [ "$plan_id" != "$id" ]; then
        error "Upgrade $id is not the run to roll back; nothing was changed."
        exit 2
    fi
    if [ "$finished" != "-" ] && [ "$accept_loss" -eq 0 ]; then
        error "The upgrade finished at $finished_at; confirm the loss of the writes since then"
        error "with --accept-data-loss. Nothing was changed."
        exit 2
    fi
    if [ "$assume_yes" -eq 0 ]; then
        error "Refusing to restore $point without confirmation; run 'papaia-ctl rollback'."
        exit 2
    fi
    info "Continuing the rollback with the papaia-ctl of the checkout."
    # The add-ons' erasure journals run with the trigger `rollback` (lib/module_actions.py).
    # shellcheck disable=SC2034  # read by cmd_restore in lib/sh/backup.sh
    RESTORE_TRIGGER="rollback"
    local -a flags=(--config-dir="$CONFIG_DIR" --restore-point="$point" --restart-clean
        --identity=- -y)
    [ "$insecure_images" = "1" ] && flags+=(--insecure-images)
    cmd_restore ${flags[@]+"${flags[@]}"}
    if ! py_cli upgrade-stage rollback-done --upgrade-id="$id"; then
        error "Restore point $point was restored, but the run could not be closed; the write"
        error "lock stays. Check the installation, then run 'papaia-ctl upgrade --release-lock -y'."
        exit 3
    fi
    local rc=0
    cmd_doctor --config-dir="$CONFIG_DIR" || rc=$?
    if [ "$rc" -ne 0 ]; then
        error "The rollback is complete, but doctor reports a failure (above)."
        exit 3
    fi
    # Doctor cannot know of a check that did not finish.
    if [ -n "${_ERASURE_PROBLEM:-}" ]; then
        error "The rollback is complete, but $_ERASURE_PROBLEM (see above);"
        error "run 'papaia-ctl person verify-erasures'."
        exit 3
    fi
    success "rollback complete: back at restore point $point."
}

# Run one migration script in a subshell. $1 id, $2 version, $3 path, $4 kind,
# $5 from version, $6 target version.
_run_migration() {
    local id="$1" version="$2" path="$3" kind="$4" from="$5" to="$6"
    local started=$SECONDS rc=0
    info "  $id"
    (
        cd "$REPO_ROOT" || exit 1
        # PYTHONPATH lets .py migrations import lib.* — YAML/.env manipulation
        # stays on the Python side of the split, exactly as in the CLI.
        export PAPAIA_CONFIG_DIR="$CONFIG_DIR" \
               PAPAIA_REPO_ROOT="$REPO_ROOT" \
               PAPAIA_FROM_VERSION="$from" \
               PAPAIA_TO_VERSION="$to" \
               PAPAIA_MIGRATION_VERSION="$version" \
               PYTHONPATH="$REPO_ROOT/tools${PYTHONPATH:+:$PYTHONPATH}"
        case "$kind" in
            sh) bash "$path" ;;
            py) "$PYTHON_BIN" "$path" ;;
            *)  echo "unknown migration kind: $kind" >&2; exit 1 ;;
        esac
    ) || rc=$?
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi
    py_cli upgrade-record --migration-id="$id" --duration="$((SECONDS - started))"
}

# Verifies a signed suite bill of materials (docs/compatibility.md). Read-only and
# independent of an installation, so it needs no setup.
cmd_suite_verify() {
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --bom=*) extra+=(--bom="${1#*=}") ;;
            --signature=*) extra+=(--signature="${1#*=}") ;;
            --key=*) extra+=(--key="${1#*=}") ;;
            --fingerprint=*) extra+=(--fingerprint="${1#*=}") ;;
            --suite=*) extra+=(--suite="${1#*=}") ;;
            --scope=*) extra+=(--scope="${1#*=}") ;;
            --json) extra+=(--json) ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for suite verify: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$DEFAULT_CONFIG_DIR"
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        extra+=(--test-trust-anchor="${TEST_TRUST_ANCHOR:-}")
        [ -n "$IMAGES_CORRELATION_ID" ] && extra+=(--correlation-id="$IMAGES_CORRELATION_ID")
    fi
    py_cli suite-verify ${extra[@]+"${extra[@]}"}
}

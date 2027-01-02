# shellcheck shell=bash
# papaia-ctl — `addon` command family: install / start / upgrade / rollback / list / stop / check /
# components / remove / uninstall.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

_addon_path() {
    local addon_name="$1"
    py_cli addon-path --name="$addon_name"
}

# The Compose project of add-on $1 (lib/deployment.py, addon_project): the one its entry
# records, its directory's name for an add-on an earlier core installed, the one `addon
# install` will record for one not registered yet. Fails, with nothing run, when there is no
# usable one, and when it is the core stack's own project: every compose call of the add-on
# would act on the core.
# $2 = `own`, or `install` before the add-on is registered: fails with 4 as well when the
# project belongs to another installation on this host (lib/addon_owner.py).
_addon_project() {
    local project rc=0
    project="$(py_cli addon-project --name="$1" ${2:+--check="$2"})" || rc=$?
    [ "$rc" -ne 4 ] || return 4
    [ "$rc" -eq 0 ] || return 1
    case "$project" in
        ""|.|..|*/*)
            error "Cannot tell which containers belong to addon $1: no usable Compose project name."
            return 1
            ;;
    esac
    if [ "$project" = "$(_addon_core_project)" ]; then
        error "Cannot tell which containers belong to addon $1: its Compose project '$project' is the core's."
        return 1
    fi
    printf '%s\n' "$project"
}

# Before a command changes anything for add-on $1: fails with 4 when its Compose project
# belongs to another installation on this host ($2 as in _addon_project). In a distributed
# installation the add-on runs on its node, which this host's Docker does not see. Any other
# failure is left to the call that needs the project.
_addon_require_own() {
    local mode rc=0
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    _addon_project "$1" "${2:-own}" > /dev/null || rc=$?
    [ "$rc" -ne 4 ] || return 4
}

# The core stack's Compose project: COMPOSE_PROJECT_NAME of the root .env, "papaia" when
# unset (as lib/backup.py and `uninstall` read it).
_addon_core_project() {
    local env="${REPO_ROOT:-}/src/.env" line value=""
    if [ -f "$env" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            line="${line%$'\r'}"
            case "$line" in
                COMPOSE_PROJECT_NAME=*) value="${line#COMPOSE_PROJECT_NAME=}" ;;
            esac
        done < "$env"
        value="${value#\"}"; value="${value%\"}"
        value="${value#\'}"; value="${value%\'}"
    fi
    printf '%s\n' "${value:-papaia}"
}

# A restore that was cut off before it merged the held add-on names left them in state/
# (lib/addon_forget.py). They are merged before anything takes or releases a name; `start`
# does the same (lib/sh/lifecycle.sh).
_complete_name_restore() {
    [ -f "$CONFIG_DIR/state/names-restore/names-tombstones.json" ] || return 0
    py_cli names-restore-merge
}

cmd_addon_install() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" addon_path="" addon_version="" force=0
    local node="" insecure_images=0 accept_unlisted=0
    local catalog="" accept_names="" dry_run=0 json=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --node=*) node="${1#*=}" ;;
            --path=*) addon_path="${1#*=}" ;;
            --version=*) addon_version="${1#*=}" ;;
            --catalog=*) catalog="${1#*=}" ;;
            --accept-names=*) accept_names="${1#*=}" ;;
            --dry-run) dry_run=1 ;;
            --json) json=1 ;;
            --force) force=1 ;;
            --insecure-images) insecure_images=1 ;;
            --accept-unlisted-images) accept_unlisted=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon install <name> (--path=PATH | --catalog=NAME) [--version=VER] [--accept-names=HASH] [--dry-run [--json]] [--force]"
        exit 2
    fi
    if [ -n "$catalog" ] && [ -n "$addon_path" ]; then
        error "Give --path or --catalog, not both."
        exit 2
    fi
    if [ "$json" -eq 1 ] && [ "$dry_run" -eq 0 ]; then
        error "--json only goes with --dry-run."
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _complete_name_restore || exit 2
    if [ -n "$catalog" ]; then
        addon_path="$(py_cli addon-catalog-path --name="$addon_name" --catalog="$catalog" | tr -d '\r')" || exit 2
    fi
    _addon_require_own "$addon_name" install || exit 2
    # One correlation id for the check, the registration and the acceptance.
    _addon_correlation_id
    # The add-on's images before it is registered: listed with digest and signature
    # in the bill of materials, or shown and, with --accept-unlisted-images, kept in a
    # pending file. Without --path the registered directory; an add-on that is neither
    # is refused by addon-install below, before anything is written.
    local image_path="$addon_path" pending=""
    [ -z "$image_path" ] && image_path="$(_addon_path "$addon_name" 2>/dev/null || true)"
    # A dry run registers nothing, so it accepts no image either.
    if [ -n "$image_path" ] && [ "$dry_run" -eq 0 ]; then
        local -a image_flags=(--addon="$addon_name" --addon-path="$image_path")
        if [ "$accept_unlisted" -eq 1 ]; then
            pending="$(mktemp)"
            _ADDON_TMPFILES+=("$pending")
            trap _addon_cleanup EXIT INT TERM
            image_flags+=(--accept-unlisted-images --pending-file="$pending")
        fi
        _verify_addon_images addon-install "$insecure_images" "$addon_name" "$image_path" \
            ${image_flags[@]+"${image_flags[@]}"}
    fi
    local -a extra=()
    [ -n "$addon_path" ]    && extra+=(--path="$addon_path")
    [ -n "$addon_version" ] && extra+=(--version="$addon_version")
    [ "$force" -eq 1 ]      && extra+=(--force)
    [ -n "$node" ]          && extra+=(--node="$node")
    [ -n "$accept_names" ]  && extra+=(--accept-names="$accept_names")
    # Confirms the files too, for a module of the suite no bill of materials lists.
    [ "$accept_unlisted" -eq 1 ] && extra+=(--accept-files)
    [ "$dry_run" -eq 1 ]    && extra+=(--dry-run)
    [ "$json" -eq 1 ]       && extra+=(--json)
    # The offer check (Paperless only with its gate in the bill of materials) reads the
    # bill of materials of scope `test` with the same anchor as the image check above.
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        extra+=(--test-trust-anchor="$TEST_TRUST_ANCHOR" --correlation-id="$IMAGES_CORRELATION_ID")
    fi
    local rc=0
    py_cli addon-install --name="$addon_name" ${extra[@]+"${extra[@]}"} || rc=$?
    if [ "$rc" -ne 0 ]; then
        [ -s "$pending" ] && error "addon install did not complete; no image was accepted."
        exit "$rc"
    fi
    [ "$dry_run" -eq 0 ] || return 0
    # Only now that the add-on is registered: the images the operator accepted, recorded
    # and audited (checked once more against the bill of materials).
    if [ -n "$pending" ] && [ -s "$pending" ]; then
        local -a accept=(--addon="$addon_name" --pending-file="$pending"
            --correlation-id="$IMAGES_CORRELATION_ID")
        # The acceptance is checked with the anchor the image check was given.
        [ -n "${TEST_TRUST_ANCHOR:-}" ] && accept+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
        if ! py_cli image-accept ${accept[@]+"${accept[@]}"}; then
            error "The add-on is registered, but its images were not accepted; 'addon start'"
            error "refuses them. Re-run 'papaia-ctl addon install $addon_name --accept-unlisted-images'."
            exit 2
        fi
    fi
    # Registered either way (exit 0): the values may follow in the .env before the start.
    local open=""
    open="$(py_cli addon-open-values --name="$addon_name" | tr -d '\r' | paste -sd ' ' -)" || open=""
    if [ -n "$open" ]; then
        warn "Addon $addon_name is installed, but there is no value yet for $open."
        warn "Set it in $CONFIG_DIR/addons/$addon_name/.env; 'papaia-ctl addon start $addon_name' refuses until then."
        return 0
    fi
    success "addon install complete: $addon_name"
}

# Run `docker compose <verb>` for one addon with the project name, compose files
# and env files that stay consistent between bring-up and teardown.
#
# Override files from $CONFIG_DIR/overrides/addons/ follow the naming pattern
# docker-compose.<addon_name>[-<suffix>].override.yml and are not picked up by
# the core compose loop (which globs overrides/ directly).  `py_cli
# addon-override-files` attributes each file to its owning addon by longest
# registered-name match, so `qdrant` does not pull in `qdrant-ingest`'s
# overrides -- a bare docker-compose.${addon_name}-* glob cannot tell them apart.
#
# The root .env is passed as --env-file so root vars (COMPOSE_PROJECT_NAME,
# DOCKER_NETWORK, PAPAIA_PROJECT, PAPAIA_HOST, …) are available for interpolation
# in the addon compose file even when papaia-ctl runs in a subprocess without
# the full host environment (e.g. the papaia-manager container), and --
# critically -- so a templated `networks.*.name`
# (${PAPAIA_PROJECT:-papaia}-<addon>-net) resolves to the same per-deployment
# bridge at `down` as it did at `up`.  Without it, teardown would resolve the
# bare fallback and leave the real network orphaned.  (PAPAIA_PROJECT rather
# than COMPOSE_PROJECT_NAME because the `-p <addon>` below pins the latter to
# the addon name in compose's interpolation env.)  --env-file disables compose's
# auto-discovery of the project .env, so the addon's own .env is passed second
# (higher precedence). A third env file, last, holds the keys the core owns (the
# project, the configuration and PKI directories, the security profile and the mode;
# lib/addon_core_env.py) with the root .env's values: an addon .env that names one
# of them (a module's .env.example may, for its own operation without the core)
# neither shadows nor blanks it.
#
# Without the addon's docker-compose.yml (a deleted or half-written addon
# directory) compose cannot build the project, and `stop`/`down` fall back to
# project-name-only mode. There the COMPOSE_PROJECT_NAME of the root .env passed
# below wins over `-p`, so the call stops or removes the CORE stack instead of the
# addon. Such an addon is therefore handled by name alone (see
# _addon_compose_by_name), and anything that needs the file is refused. The same
# fallback happens when the file is there but does not load (see
# _addon_compose_with_env).
#
# $1 verb, $2 addon_name, $3 addon_path, rest = extra `docker compose` args.
_addon_compose() {
    local verb="$1" addon_name="$2" addon_path="$3"; shift 3
    local -a extra=("$@")
    local mode
    mode="$(_topology_mode)" || return 3
    if [ "$mode" = "distributed" ]; then
        _addon_compose_distributed "$verb" "$addon_name" ${extra[@]+"${extra[@]}"}
        return
    fi
    if [ ! -f "$addon_path/docker-compose.yml" ]; then
        _addon_compose_by_name "$verb" "$addon_name" "$addon_path" ${extra[@]+"${extra[@]}"}
        return
    fi
    _addon_compose_files "$verb" "$addon_name" "$addon_path" ${extra[@]+"${extra[@]}"}
}

# `docker compose` for one add-on with its files, env files and project name on this
# host (the body of _addon_compose). $1 verb, $2 addon_name, $3 addon_path, rest = args.
_addon_compose_files() {
    local verb="$1" addon_name="$2" addon_path="$3"; shift 3
    _addon_compose_with_env "$verb" "$addon_name" "$addon_path" "$addon_path/.env" "$@"
}

# The same with the add-on env file $4 in place of the checkout's .env.
_addon_compose_with_env() {
    local verb="$1" addon_name="$2" addon_path="$3" addon_env="$4"; shift 4
    local -a extra=("$@")
    local -a compose_files=(-f "$addon_path/docker-compose.yml")
    if [ -d "$CONFIG_DIR/overrides/addons" ]; then
        local f
        # A verb that starts containers leaves out the join of a network another add-on
        # offers while that network does not exist (addon_api 17); the warning names the
        # add-on and the network, and the add-on starts without the join.
        local -a selection=(--name="$addon_name")
        case "$verb" in
            up|run|create|start|restart) selection+=(--usable) ;;
        esac
        while IFS= read -r f; do
            [ -n "$f" ] && [ -f "$f" ] && compose_files+=(-f "$f")
        done < <(py_cli addon-override-files ${selection[@]+"${selection[@]}"} 2> >(grep '^WARNING: ' >&2 || true))
    fi
    local -a env_files=()
    local root_env="$REPO_ROOT/src/.env" core_env=""
    [ -f "$root_env" ] && env_files+=(--env-file "$root_env")
    [ -f "$addon_env" ] && env_files+=(--env-file "$addon_env")
    # Pin the compose project name to the add-on's own project (lib/deployment.py,
    # addon_project): the one recorded at install, or for an add-on an earlier core
    # installed the name of its directory, under which its containers and volumes exist.
    # Without -p the root .env passed above carries COMPOSE_PROJECT_NAME=<core>, which
    # would bring the add-on up under the core stack's project. The directory name is no
    # longer used for a new add-on: the suite modules all ship `deploy/papaia-addon`, so
    # they shared one project: `up` of one counted the others as orphans, and the
    # `--remove-orphans` of `addon upgrade` and `addon rollback` removed them.
    # A verb that acts on containers is refused for the project of another installation.
    local project check=own
    [ "$verb" != "config" ] || check=""
    project="$(_addon_project "$addon_name" "$check")" || return $?
    # With PAPAIA_IMAGE_MIRROR, the add-on's images come through the mirror like the core's,
    # from the override written for exactly the compose file used here (last, so it wins).
    # The image check verifies them at the mirror (lib/images.py, mirrored).
    local mirror_override
    mirror_override="$(mktemp)"
    if ! py_cli addon-image-mirror --name="$addon_name" --path="$addon_path" \
            --out="$mirror_override" > /dev/null; then
        rm -f "$mirror_override"
        error "Could not write the image mirror override of add-on $addon_name."
        return 2
    fi
    if [ -s "$mirror_override" ]; then
        compose_files+=(-f "$mirror_override")
    fi
    # The keys of the add-on's environment the core owns (lib/addon_core_env.py) come last,
    # with the root .env's values, so the add-on's .env can neither shadow nor blank them.
    if [ -f "$root_env" ]; then
        core_env="$(mktemp)"
        if ! py_cli addon-core-env --root-env="$root_env" --out="$core_env"; then
            rm -f "$core_env" "$mirror_override"
            error "Could not write the keys add-on $addon_name takes from the core."
            return 2
        fi
        env_files+=(--env-file "$core_env")
    fi
    # `stop`, `down` and `ps` act on what exists. When the files above do not load (the
    # add-on's .env is missing, so a `${VAR:?}` of its compose file is unset, or an override
    # is broken), Compose falls back to project-name-only mode and takes
    # COMPOSE_PROJECT_NAME over `-p` (cmd/compose/compose.go, projectOrName); unless the
    # environment sets it, Compose copies it from the root .env passed above, and the call
    # would act on every container, network and, with -v, volume of the CORE stack. Every
    # call therefore carries the add-on's project as COMPOSE_PROJECT_NAME. For these verbs
    # the files are also checked first, and an add-on whose files do not load is addressed
    # by its project name alone, as when its compose file is missing.
    local rc=0
    case "$verb" in
        stop|down|ps|rm)
            if ! COMPOSE_PROJECT_NAME="$project" docker compose -p "$project" \
                    ${compose_files[@]+"${compose_files[@]}"} ${env_files[@]+"${env_files[@]}"} \
                    config -q > /dev/null 2>&1; then
                [ -z "$core_env" ] || rm -f "$core_env"
                rm -f "$mirror_override"
                warn "The compose files of addon $addon_name do not load -- running 'docker compose $verb' for project '$project' by name only."
                (
                    unset COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR
                    docker compose -p "$project" "$verb" ${extra[@]+"${extra[@]}"}
                ) || rc=$?
                return "$rc"
            fi
            ;;
    esac
    COMPOSE_PROJECT_NAME="$project" docker compose -p "$project" ${compose_files[@]+"${compose_files[@]}"} ${env_files[@]+"${env_files[@]}"} "$verb" ${extra[@]+"${extra[@]}"} || rc=$?
    [ -z "$core_env" ] || rm -f "$core_env"
    rm -f "$mirror_override"
    return "$rc"
}

# `docker compose -p <project> stop|down|rm` for an addon whose docker-compose.yml
# is missing. Neither -f nor --env-file is passed, so nothing but the project
# name tells compose what to act on, and the COMPOSE_* variables of the caller
# are dropped for the same reason. Compose then finds the containers (and, for
# `down`, the networks and, with -v, the volumes) carrying that project's label.
# Any other verb needs the file and is refused.
#
# $1 verb, $2 addon_name, $3 addon_path, rest = extra `docker compose` args.
_addon_compose_by_name() {
    local verb="$1" addon_name="$2" addon_path="$3"; shift 3
    local project
    case "$verb" in
        stop|down|rm) ;;
        *)
            error "Cannot run 'docker compose $verb' for addon $addon_name: $addon_path/docker-compose.yml not found."
            return 1
            ;;
    esac
    project="$(_addon_project "$addon_name" own)" || return $?
    warn "$addon_path/docker-compose.yml not found -- running 'docker compose $verb' for project '$project' by name only."
    (
        unset COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR
        docker compose -p "$project" "$verb" "$@"
    )
}

# Append the images the add-on $1 at $2 starts to the list file $3, resolved by compose
# with the same files and env files as `up`, the env being the one `up` will see: the
# bundle .env of the configuration, which `start` (lib.addons.materialize_addon_env) and a
# node (lib/node_shell.py) copy over the checkout's before `up`, else the checkout's
# (lib/addons.py, start_listing_env). A key the core fills only after `up` (the module key, made once
# LiteLLM runs) and that is still empty gets a stand-in, as in the copy `up` reads
# (lib/addons.py, materialize_addon_env); see _addon_listed_images. Read on this host also
# in a distributed installation: only the files are needed, not the node.
_addon_image_list() {
    _addon_listed_images start "$@"
}

# The images `up` will start for an add-on that `addon install` is about to register, before
# anything is written. Its bundle .env does not exist yet (or lacks the keys of a newer
# version), and a source checkout has no .env, so the add-on's required variables have no
# value. The env is therefore the one install and start will leave for `up`, as far as it is
# known now (lib/addons.py, image_listing_env): the bundle .env completed with the keys of
# the checkout's .env.example, and a stand-in for every value set later (a generated
# secret, a prompt's answer, the model key). `addon start` checks them again with the bundle
# .env itself.
_addon_install_image_list() {
    _addon_listed_images install "$@"
}

# The images `up` will start for the new version of an add-on that `addon upgrade` is about
# to switch to, before the restore point is taken or anything is written: listed as for
# `addon install`, from the bundle .env completed with the keys of the new version's
# .env.example (what the upgrade will leave for `up`).
_addon_upgrade_image_list() {
    _addon_listed_images upgrade "$@"
}

# $1 install|upgrade|start, $2 addon_name, $3 addon_path, $4 list file the images are appended to.
# The env of the listing comes from `addon-image-env --for=$1`, once with each of two
# stand-ins for the values set later; equal lists show that no image depends on such a
# value, so they are exactly the images `up` starts, now and once the values exist.
#
# A service of the add-on may name the checkout's .env as its `env_file` (the short form,
# required): `start` copies the bundle .env there before `up` (materialize_addon_env), but
# a fresh checkout has none, and `config` refuses a missing required env file. The long
# form with `required: false` needs a newer Docker Compose than the core's minimum (2.20.0).
# So while the images are listed, a missing .env is stood in for by an empty one, which
# sets no value (only the container environment reads it, never the interpolation), and
# removed afterwards: on success, on an error and on INT, TERM or HUP. Only a file this
# listing created is removed, and only while it is still empty; an existing .env, or a link
# of that name, is never touched.
_addon_listed_images() {
    local addon_path="$3" made="" rc=0
    if [ -f "$addon_path/docker-compose.yml" ] && [ ! -e "$addon_path/.env" ] &&
            [ ! -L "$addon_path/.env" ]; then
        # noclobber: created only if nothing of that name appeared in the meantime.
        if ( set -C; : > "$addon_path/.env" ) 2> /dev/null; then
            made="$addon_path/.env"
        fi
    fi
    if [ -z "$made" ]; then
        ( _addon_list_images "$@" ) || rc=$?
    else
        (
            trap '[ -f "$made" ] && [ ! -L "$made" ] && [ ! -s "$made" ] && rm -f "$made"' EXIT
            trap 'exit 129' HUP
            trap 'exit 130' INT
            trap 'exit 143' TERM
            _addon_list_images "$@"
        ) || rc=$?
    fi
    [ "$rc" -eq 0 ] || exit "$rc"
}

_addon_list_images() {
    local purpose="$1" addon_name="$2" addon_path="$3" out="$4" rc=0 i nothing env_for
    nothing="Nothing was started."
    env_for="$purpose"
    [ "$purpose" = install ] && nothing="Nothing was installed."
    if [ "$purpose" = upgrade ]; then
        nothing="Nothing was changed."
        env_for=install
    fi
    if [ ! -f "$addon_path/docker-compose.yml" ]; then
        error "Add-on $addon_name: $addon_path/docker-compose.yml not found; its images cannot be checked."
        exit 2
    fi
    local -a stand_ins=(a b) envs=() lists=()
    for i in 0 1; do
        envs+=("$(mktemp)")
        lists+=("$(mktemp)")
    done
    for i in 0 1; do
        if ! py_cli addon-image-env --for="$env_for" --name="$addon_name" --path="$addon_path" \
                --stand-in="${stand_ins[$i]}" --out="${envs[$i]}"; then
            rc=2
            break
        fi
        if ! _addon_compose_with_env config "$addon_name" "$addon_path" "${envs[$i]}" \
                --images > "${lists[$i]}"; then
            error "Could not list the images of add-on $addon_name. $nothing"
            rc=2
            break
        fi
        # Compose prints the images in no fixed order.
        LC_ALL=C sort -u -o "${lists[$i]}" "${lists[$i]}"
    done
    if [ "$rc" -eq 0 ] && ! cmp -s "${lists[0]}" "${lists[1]}"; then
        error "The images of add-on $addon_name depend on a value the install or the start sets"
        error "later (a generated secret, a prompt's answer or the model key), so they cannot be"
        error "checked before it exists. $nothing"
        rc=2
    fi
    [ "$rc" -eq 0 ] && cat "${lists[0]}" >> "$out"
    rm -f ${envs[@]+"${envs[@]}"} ${lists[@]+"${lists[@]}"}
    [ "$rc" -eq 0 ] || exit "$rc"
}

# Check the images of one add-on before it is registered or started (lib/images.py).
# $1 command, $2 1 for --insecure-images, $3 addon_name, $4 addon_path,
# rest = extra image-verify flags
_verify_addon_images() {
    local command="$1" insecure="$2" addon_name="$3" addon_path="$4"
    shift 4
    local list verified=0 lister=_addon_image_list
    # Before the add-on is registered: the env install and start will leave for `up`.
    [ "$command" = "addon-install" ] && lister=_addon_install_image_list
    # Before the add-on is switched to a new version (cmd_addon_upgrade): the env the
    # upgrade will leave for `up`.
    [ "${ADDON_IMAGES_BEFORE_SWITCH:-0}" -eq 1 ] && lister=_addon_upgrade_image_list
    list="$(mktemp)"
    ( "$lister" "$addon_name" "$addon_path" "$list" &&
        _verify_images "$command" "$REPO_ROOT" "" 0 "$insecure" \
            --addon-images="$addon_name=$list" "$@" ) || verified=$?
    rm -f "$list"
    [ "$verified" -eq 0 ] || exit 2
}

# What a restore left due before add-on $1 (at $2) starts (lib/module_actions.py): its
# erasure journal applied again (`erasure-replay`) and the holder's own step
# (`post-restore`), each as `docker compose run --rm` of the service the add-on declares,
# which starts its databases first and no other service. A failed or unreadable step keeps
# the add-on down and stays due for its next start. Returns 0 when nothing is due.
# Without an erasure journal at the backup target the module is told so and may apply its
# own copy; what cannot be applied then is a warning (lib/erasure_targetless.py).
_module_actions_before_up() {
    local addon_name="$1" addon_path="$2"
    local marker="$CONFIG_DIR/module-actions.pending"
    [ -e "$marker" ] || [ -L "$marker" ] || return 0
    local plan="" rc=0
    plan="$(py_cli module-actions-pending --name="$addon_name")" || rc=$?
    if [ "$rc" -eq 4 ]; then
        error "Add-on $addon_name was not started (see above)."
        return 3
    fi
    if [ "$rc" -ne 0 ]; then
        error "Add-on $addon_name was not started: the steps a restore left due before its"
        error "start cannot be read ($marker)."
        return 3
    fi
    [ -n "$plan" ] || return 0
    local trigger="" cid="" target="" action status output recorded kind text
    local -a parts=() piped=() run_flags=() done_flags=()
    while IFS=$'\t' read -r -a parts; do
        case "${parts[0]:-}" in
            TRIGGER) trigger="${parts[1]:-}"; cid="${parts[2]:-}" ;;
            TARGET) target="${parts[1]:-}" ;;
            ACTION)
                action="${parts[1]}"
                run_flags=() done_flags=()
                if [ "$action" = erasure-replay ] && [ -n "$target" ]; then
                    run_flags=(-e "PAPAIA_ERASURE_TARGET=$target")
                    done_flags=(--target="$target")
                fi
                info "  addon $addon_name: $action of the $trigger before it starts"
                status=0
                # Standard input closed: the step reads nothing from the operator, and the
                # loop's own input must stay with the loop. The output is kept as well: an
                # `erasure-replay` that prints its `erasure_replayed` row reports its counts.
                output="$(mktemp)"
                if ! _addon_compose run "$addon_name" "$addon_path" --rm -T \
                        -e "PAPAIA_ERASURE_TRIGGER=$trigger" -e "PAPAIA_CORRELATION_ID=$cid" \
                        ${run_flags[@]+"${run_flags[@]}"} \
                        "${parts[@]:2}" < /dev/null | tee "$output"; then
                    piped=(${PIPESTATUS[@]+"${PIPESTATUS[@]}"})
                    status="${piped[0]:-1}"
                fi
                recorded="" rc=0
                recorded="$(py_cli module-actions-done --name="$addon_name" --action="$action" \
                    --exit-code="$status" --output="$output" \
                    ${done_flags[@]+"${done_flags[@]}"})" || rc=$?
                rm -f "$output"
                if [ "$rc" -eq 4 ]; then
                    error "Add-on $addon_name was not started (see above). The step stays due:"
                    error "'papaia-ctl addon start $addon_name' runs it again first."
                    return 3
                elif [ "$rc" -ne 0 ]; then
                    error "Could not record $action of add-on $addon_name; it was not started."
                    return 3
                fi
                while IFS=$'\t' read -r kind text; do
                    case "$kind" in
                        COUNT) info "  addon $addon_name: $text" ;;
                        WARN) warn "  $text" ;;
                        SETTLED) status=0 ;;
                    esac
                done <<< "$recorded"
                if [ "$status" -ne 0 ]; then
                    error "$action of add-on $addon_name failed (exit $status); the add-on was"
                    error "not started. The step stays due: 'papaia-ctl start --addons' or"
                    error "'papaia-ctl addon start $addon_name' runs it again first."
                    return 3
                fi
                ;;
        esac
    done <<< "$plan"
    return 0
}

_addon_compose_up() {
    _module_actions_before_up "$1" "$2" || return $?
    local up_flags=(-d)
    if _stopped_containers_go_stale; then
        up_flags+=(--force-recreate)
    fi
    if _pull_quietly; then
        up_flags+=(--quiet-pull)
    fi
    _addon_compose up "$1" "$2" ${up_flags[@]+"${up_flags[@]}"}
}

# An add-on of a distributed installation runs on its node; the node's shim starts and
# stops it with the same project name, files and env files as here.
# $1 verb, $2 addon name, rest = the extra `docker compose` args of the caller
_addon_compose_distributed() {
    local verb="$1" addon_name="$2"; shift 2
    _cluster_require_unlocked
    case "$verb" in
        up|stop|down) : ;;
        *)
            error "'docker compose $verb' for add-on $addon_name runs on its node: use"
            error "'papaia-ctl node' there, or 'papaia-ctl status --addons'."
            return 2
            ;;
    esac
    local arg
    for arg in "$@"; do
        case "$arg" in
            -v|--volumes)
                warn "Add-on $addon_name: its volumes stay on its node; delete them there."
                ;;
        esac
    done
    py_cli cluster-addon --name="$addon_name" --verb="$verb"
}

# After `addon start`, the add-on's egress network exists. papaia-egress joins it at
# once (recreated with every usable core override), so the add-on's way out does not
# stay closed until the next `papaia-ctl start`. A failure is reported, not fatal: the
# add-on runs, and its egress stays closed until the operator starts the core again.
# $1 = addon name
_egress_attach() {
    local addon_name="$1"
    local attachment="$CONFIG_DIR/overrides/docker-compose.$addon_name.egress.override.yml"
    [ -f "$attachment" ] || return 0
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    _core_overrides quiet
    local entry found=0
    for entry in ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}; do
        [ "$entry" = "$attachment" ] && found=1
    done
    if [ "$found" -eq 0 ]; then
        warn "The egress network of $addon_name does not exist; its egress stays closed."
        warn "Run 'papaia-ctl start' once the add-on runs."
        return 0
    fi
    info "Joining papaia-egress to the egress network of $addon_name"
    if ! docker compose -f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"} \
            --env-file "$REPO_ROOT/src/.env" up -d --no-deps papaia-egress; then
        warn "papaia-egress did not join the egress network of $addon_name; its egress stays"
        warn "closed. Run 'papaia-ctl start' to retry."
    fi
}

# After `addon upgrade` or `addon rollback` recreated the add-on from another version, its
# egress follows the version it runs now, as `addon start` sets it up: papaia-egress joins
# the egress network of a version that declares one (the step of _egress_attach), and leaves
# the network of a version that does not, which the render removed the attachment for. Only
# with the core on one host and papaia-egress running: with the core down, in a distributed
# installation, or for an add-on that was not recreated (--no-restart, not running) nothing
# of the core is touched, and the next `papaia-ctl start` does it. A failure is reported, not
# fatal, and names `papaia-ctl start`.
# $1 = addon name, $2 = 1 when the attachment override existed before the switch
_egress_follow() {
    local addon_name="$1" had="${2:-0}"
    local attachment="$CONFIG_DIR/overrides/docker-compose.$addon_name.egress.override.yml"
    [ -f "$attachment" ] || [ "$had" -eq 1 ] || return 0
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    _core_overrides quiet
    if [ -z "$(docker compose -f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"} \
            --env-file "$REPO_ROOT/src/.env" ps --status running --quiet papaia-egress \
            2>/dev/null)" ]; then
        return 0
    fi
    if [ -f "$attachment" ]; then
        _egress_attach "$addon_name"
        return 0
    fi
    info "Taking papaia-egress off the egress network of $addon_name"
    if ! docker compose -f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"} \
            --env-file "$REPO_ROOT/src/.env" up -d --no-deps papaia-egress; then
        warn "papaia-egress did not leave the egress network of $addon_name. Run"
        warn "'papaia-ctl start' to retry."
    fi
}

# After `addon start`, `addon remove` and `addon uninstall`, the Docker gate of the
# manager learns the changed list of compose projects (the override the render just
# wrote or removed, docs/docker-gate.md): a running gate is recreated with every usable
# core override, so the manager shows the add-on's containers, or stops showing them,
# without waiting for the next `papaia-ctl start`. Its image is checked first as `start`
# checks it (digest and signature against the bill of materials); an image that fails
# the check is not started. A gate that does not run (the manager is off) is left alone;
# a failure is reported, not fatal: the gate keeps its former list until the next start.
# $1 = addon name, $2 = start|remove|uninstall, $3 = 1 for --insecure-images
_docker_gate_refresh() {
    local addon_name="$1" verb="${2:-start}" insecure="${3:-0}"
    # After a start without add-on projects to name, nothing changed for the gate.
    if [ "$verb" = start ]; then
        [ -f "$CONFIG_DIR/overrides/docker-compose.docker-gate-projects.override.yml" ] \
            || return 0
    fi
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    _core_overrides quiet
    local -a gate_args=(-f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}
        --env-file "$REPO_ROOT/src/.env")
    local running
    running="$(docker compose ${gate_args[@]+"${gate_args[@]}"} ps --status running --quiet \
        papaia-docker-gate 2>/dev/null)" || return 0
    [ -n "$running" ] || return 0
    if [ "$verb" = start ]; then
        info "Naming the compose project of $addon_name to the Docker gate of the manager"
    else
        info "Taking the compose project of $addon_name off the Docker gate of the manager"
    fi
    local list verified=0
    list="$(mktemp)"
    if ! docker compose ${gate_args[@]+"${gate_args[@]}"} config --images papaia-docker-gate > "$list"; then
        verified=1
    else
        ( _verify_images start "$REPO_ROOT" "$list" 0 "$insecure" ) || verified=$?
    fi
    rm -f "$list"
    if [ "$verified" -ne 0 ]; then
        warn "The image of the Docker gate did not pass the check; the gate keeps its former"
        warn "list of projects until the next 'papaia-ctl start'."
        return 0
    fi
    if ! docker compose ${gate_args[@]+"${gate_args[@]}"} up -d --no-deps papaia-docker-gate; then
        warn "The Docker gate did not take the change for $addon_name; the manager shows"
        warn "it after the next 'papaia-ctl start'."
    fi
}

# After `addon start`, and after `addon upgrade` and `addon rollback` when they recreated
# the containers, on one host while the core runs, the add-on is usable at once, without a
# `papaia-ctl start` of the core:
# 1. the running core services its override attaches (`networks.attach`, the proxy of its
#    host names, the services of its isolated networks) join its networks: recreated with
#    every usable core override, after the image check `start` runs; a core service that
#    does not run (its profile is off) stays off;
# 2. npm-provision creates the proxy hosts of its host names;
# 3. keycloak-role-sync, with the realm sync at its end, gives the realm its clients,
#    `aud-*` scopes, exchange policies and azp allow lists, so confirmed pairings with it
#    take effect.
# A step that fails is reported, not fatal: the add-on runs, and the message names the
# command that completes it. With the core down, or in a distributed installation, the
# next `papaia-ctl start` does all three, and the command says so.
# $1 = addon name, $2 = 1 for --insecure-images
_addon_connect_core() {
    local addon_name="$1" insecure="${2:-0}" mode
    mode="$(_topology_mode)" || mode=""
    if [ "$mode" != "single" ]; then
        info "The next 'papaia-ctl start' connects $addon_name to the core (networks, proxy"
        info "hosts, realm)."
        return 0
    fi
    _core_overrides quiet
    local -a core_args=(-f "$COMPOSE_FILE" ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}
        --env-file "$REPO_ROOT/src/.env")
    local running
    running="$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running --quiet \
        2>/dev/null)" || running=""
    if [ -z "$running" ]; then
        info "The core does not run: the next 'papaia-ctl start' connects $addon_name to it"
        info "(networks, proxy hosts, realm)."
        return 0
    fi
    _addon_attach_core "$addon_name" "$insecure" ${core_args[@]+"${core_args[@]}"}
    local step
    # The steps themselves, not their commands: step 1 has just brought the core services
    # onto the add-on's networks, which `keycloak-role-sync` as a command would do again.
    for step in npm-provision keycloak-role-sync; do
        if ! ( _provisioning_step "$step" --config-dir="$CONFIG_DIR" ); then
            case "$step" in
                npm-provision) warn "npm-provision did not finish: the proxy may not serve the host names of $addon_name yet." ;;
                *) warn "keycloak-role-sync did not finish: the realm may lack the clients, scopes and pairings of $addon_name." ;;
            esac
            warn "Run 'papaia-ctl $step' (or 'papaia-ctl start') to complete it."
        fi
    done
}

# Adds to the caller's `services` array the services that reach a listed one by its name.
# work-web (nginx) resolves papaia-work-bff when it starts and keeps that address; `up
# --no-deps` of the backend alone leaves it on the address of the container that is gone
# (the workplace answers 502). Named in the same `up`, Compose restarts it when it recreates
# the backend (`depends_on.restart` of work-web) and leaves it alone otherwise.
_add_fronts_of_services() {
    local service has_work_bff=0 has_work_web=0
    for service in ${services[@]+"${services[@]}"}; do
        [ "$service" = "papaia-work-bff" ] && has_work_bff=1
        [ "$service" = "work-web" ] && has_work_web=1
    done
    if [ "$has_work_bff" -eq 1 ] && [ "$has_work_web" -eq 0 ]; then
        services+=("work-web")
    fi
    return 0
}

# Step 1 of _addon_connect_core. $1 = addon name, $2 = 1 for --insecure-images,
# rest = the `docker compose` file and env arguments of the core
_addon_attach_core() {
    local addon_name="$1" insecure="$2"; shift 2
    local -a core_args=("$@")
    local override="$CONFIG_DIR/overrides/docker-compose.$addon_name.override.yml"
    [ -f "$override" ] || return 0
    local entry found=0
    for entry in ${CORE_OVERRIDES[@]+"${CORE_OVERRIDES[@]}"}; do
        [ "$entry" = "$override" ] && found=1
    done
    if [ "$found" -eq 0 ]; then
        warn "A network of $addon_name does not exist; the core services it attaches join it"
        warn "at the next 'papaia-ctl start'."
        return 0
    fi
    local service listed
    local -a services=()
    listed="$(py_cli override-services --file="$override")" || listed=""
    while IFS= read -r service; do
        service="${service//$'\r'/}"
        [ -z "$service" ] && continue
        # Naming a service to `up` would start it even with its profile off.
        if [ -n "$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running \
                --quiet "$service" 2>/dev/null)" ]; then
            services+=("$service")
        fi
    done <<< "$listed"
    _core_journal_leave_blocked
    [ "${#services[@]}" -gt 0 ] || return 0
    _add_fronts_of_services
    info "Joining ${services[*]} to the networks of $addon_name"
    local list verified=0
    list="$(mktemp)"
    if ! docker compose ${core_args[@]+"${core_args[@]}"} \
            config --images ${services[@]+"${services[@]}"} > "$list"; then
        verified=1
    else
        ( _verify_images start "$REPO_ROOT" "$list" 0 "$insecure" ) || verified=$?
    fi
    rm -f "$list"
    if [ "$verified" -ne 0 ]; then
        warn "The images of ${services[*]} did not pass the check; they join the networks of"
        warn "$addon_name at the next 'papaia-ctl start'."
        return 0
    fi
    if ! docker compose ${core_args[@]+"${core_args[@]}"} \
            up -d --no-deps ${services[@]+"${services[@]}"}; then
        warn "${services[*]} did not join the networks of $addon_name; run 'papaia-ctl start'"
        warn "to complete it."
    fi
}

# After the realm sync as a command (`keycloak-role-sync`, `realm-sync`) on one host with
# the core running: the core override of every active add-on is written again with the
# services of the pairings as they stand now (lib/gen_override.py, `paired_services`),
# and the running core services named in one of them, before or after, are brought up
# with the core's override files after the image check `start` runs. Compose recreates
# only a service whose definition differs from its container: a service paired since the
# last render (me-web for `papaia-me -> mcp-paperless`) joins the add-on's network, one
# whose pairing was revoked leaves it, and one recreated without the override files gets
# its networks back. A core service that does not run stays off. Never fatal: the message
# names `papaia-ctl start`, which does the same. Run from inside a container (papaia-manager
# runs the command), papaia-manager itself is left as it is: recreating it would end the
# command that runs; it joins the add-on's network at the next `papaia-ctl start`.
_core_rejoin_addon_networks() {
    local mode
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "single" ] || return 0
    local listed
    if ! listed="$(py_cli addon-core-joins)"; then
        warn "The add-on networks of the core services could not be written again;"
        warn "'papaia-ctl start' does it."
        return 0
    fi
    [ -n "$listed" ] || return 0
    _core_compose_args 0
    local -a core_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})
    local service
    local -a services=()
    while IFS= read -r service; do
        service="${service//$'\r'/}"
        [ -z "$service" ] && continue
        if [ "$service" = "papaia-manager" ] && _ctl_runtime_in_container; then
            info "papaia-manager joins the networks of its pairings at the next 'papaia-ctl start'"
            continue
        fi
        # Naming a service to `up` would start it even with its profile off.
        if [ -n "$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running \
                --quiet "$service" 2>/dev/null)" ]; then
            services+=("$service")
        fi
    done <<< "$listed"
    _core_journal_leave_blocked
    [ "${#services[@]}" -gt 0 ] || return 0
    _add_fronts_of_services
    info "Bringing ${services[*]} onto the networks of the add-ons and their pairings"
    local list verified=0
    list="$(mktemp)"
    if ! docker compose ${core_args[@]+"${core_args[@]}"} \
            config --images ${services[@]+"${services[@]}"} > "$list"; then
        verified=1
    else
        ( _verify_images start "$REPO_ROOT" "$list" 0 0 ) || verified=$?
    fi
    rm -f "$list"
    if [ "$verified" -ne 0 ]; then
        warn "The images of ${services[*]} did not pass the check; they keep their networks"
        warn "until the next 'papaia-ctl start'."
        return 0
    fi
    if ! docker compose ${core_args[@]+"${core_args[@]}"} \
            up -d --no-deps ${services[@]+"${services[@]}"}; then
        warn "${services[*]} did not take the networks of the add-ons; run 'papaia-ctl start'"
        warn "to complete it."
    fi
}

# The connection registry takes its service clients from the environment its container was
# created with, and reads the names of the add-ons again at each of its starts: with a client
# those no longer list it does not start (ADR 0060). So after a command that removed names
# and rendered the override again, a running registry is recreated from it; `up` leaves it
# alone where nothing changed. Without a service grant ever recorded there is nothing to
# follow. Only the image that runs is recreated: a newer one of a release that is not started
# yet (`upgrade` moves the add-ons first) needs the migration `start` runs.
# $1 = 1 for --insecure-images. Never fatal.
_core_follow_registry() {
    local insecure="${1:-0}" mode
    [ -f "$CONFIG_DIR/security/service-grants.yaml" ] || return 0
    mode="$(_topology_mode)" || mode=""
    if [ "$mode" = "single" ]; then
        _core_compose_args 0
        local -a core_args=(${CORE_COMPOSE_ARGS[@]+"${CORE_COMPOSE_ARGS[@]}"})
        local container image
        container="$(docker compose ${core_args[@]+"${core_args[@]}"} ps --status running \
            --quiet connect 2>/dev/null)" || container=""
        container="${container%%$'\n'*}"
        [ -n "$container" ] || return 0
        image="$(docker inspect --format '{{.Config.Image}}' "$container" 2>/dev/null)" || image=""
        local list verified=0
        list="$(mktemp)"
        if ! docker compose ${core_args[@]+"${core_args[@]}"} config --images connect > "$list" \
                || ! grep -qxF -- "$image" "$list"; then
            verified=1
        else
            ( _verify_images start "$REPO_ROOT" "$list" 0 "$insecure" ) || verified=$?
        fi
        rm -f "$list"
        if [ "$verified" -eq 0 ] \
                && docker compose ${core_args[@]+"${core_args[@]}"} up -d --no-deps connect; then
            return 0
        fi
    fi
    warn "The connection registry may still run with the service clients from before: run"
    warn "'papaia-ctl start' before it restarts, or it may refuse to start."
    return 0
}

cmd_addon_start() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" force=0 insecure_images=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --force) force=1 ;;
            --insecure-images) insecure_images=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon start <name> [--force]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _require_no_pending_post_restore
    _addon_require_own "$addon_name" || exit 2
    local -a extra=()
    [ "$force" -eq 1 ] && extra+=(--force)
    # Materialize .env from the config bundle into the checkout, then
    # render. Gates on compatibility -- a non-zero exit (set -e) must
    # abort here, before _addon_compose_up brings containers up.
    py_cli addon-start --name="$addon_name" ${extra[@]+"${extra[@]}"}
    # The add-on's certificates from its `pki:` request, before it starts; the module CA
    # of Mein Bereich follows them.
    py_cli pki-issue || exit 2
    local addon_path
    addon_path="$(_addon_path "$addon_name")"
    _verify_addon_images addon-start "$insecure_images" "$addon_name" "$addon_path"
    info "Starting addon $addon_name from $addon_path"
    _addon_compose_up "$addon_name" "$addon_path"
    _egress_attach "$addon_name"
    _docker_gate_refresh "$addon_name" start "$insecure_images"
    _addon_connect_core "$addon_name" "$insecure_images"
    _me_web_reload_module_ca
    success "addon start complete: $addon_name"
}

# `papaia-ctl addon run <addon> [<action>] [--json]`: runs an action the add-on declares
# under `actions:` as `docker compose run --rm <service> <args>` in its project, with the
# same files and env as `addon start`, and exits with the action's code. Without an
# action, lists the declared ones. Only declared actions with their fixed arguments run.
cmd_addon_run() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" action="" json=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *)
                if [ -z "$addon_name" ]; then addon_name="$1"
                elif [ -z "$action" ]; then action="$1"
                else error "addon run takes no arguments after the action: $1"; exit 2
                fi
                ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon run <name> [<action>] [--json]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ -z "$action" ]; then
        if [ "$json" -eq 1 ]; then
            py_cli addon-actions --name="$addon_name" --json
        else
            py_cli addon-actions --name="$addon_name"
        fi
        return
    fi
    local spec_file
    spec_file="$(mktemp)"
    # Not a process substitution: py_cli's exit 2 (unknown action) must stop here.
    if ! py_cli addon-action --name="$addon_name" --action="$action" > "$spec_file"; then
        rm -f "$spec_file"
        exit 2
    fi
    local -a spec=()
    local part
    while IFS= read -r -d '' part; do
        spec+=("$part")
    done < "$spec_file"
    rm -f "$spec_file"
    local addon_path
    addon_path="$(_addon_path "$addon_name")"
    info "Running action '$action' of addon $addon_name (service ${spec[0]})"
    local rc=0
    _addon_compose run "$addon_name" "$addon_path" --rm ${spec[@]+"${spec[@]}"} || rc=$?
    exit "$rc"
}

cmd_addon_stop() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" clean_up=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --clean-up) clean_up=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon stop <name> [--clean-up]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local addon_path
    addon_path="$(_addon_path "$addon_name")"
    if [ "$clean_up" -eq 1 ]; then
        info "Stopping and removing containers for addon $addon_name..."
        _addon_compose down "$addon_name" "$addon_path"
    else
        info "Stopping addon $addon_name..."
        _addon_compose stop "$addon_name" "$addon_path"
    fi
    # The catalog keeps the add-on, marked stopped (`addon start` marks it running).
    py_cli addon-state --name="$addon_name" --state=stopped \
        || warn "Addon $addon_name is stopped, but the platform catalog was not updated."
    success "addon stop complete: $addon_name"
}

# Exits 2 while another active add-on requires $1 (requires.addons), before anything is
# taken down; $2 = 1 (--force) continues with a warning.
_addon_refuse_while_required() {
    local -a dependents_args=(--name="$1")
    [ "$2" -eq 1 ] && dependents_args+=(--force)
    py_cli addon-dependents ${dependents_args[@]+"${dependents_args[@]}"} || exit 2
}

cmd_addon_remove() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" force=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --force) force=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon remove <name> [--force]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _addon_refuse_while_required "$addon_name" "$force"
    local chat_content=0
    _addon_has_chat_content "$addon_name" && chat_content=1
    py_cli addon-remove --name="$addon_name"
    if [ "$chat_content" -eq 1 ]; then
        _librechat_sync_addon_content "$addon_name"
    fi
    _docker_gate_refresh "$addon_name" remove
    success "addon remove complete: $addon_name"
}

cmd_addon_check() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --target-core=*) extra+=(--target-core="${1#*=}") ;;
            --target-version=*) extra+=(--target-version="${1#*=}") ;;
            --target-addon-api=*) extra+=(--target-addon-api="${1#*=}") ;;
            --target-min-addon-api=*) extra+=(--target-min-addon-api="${1#*=}") ;;
            --json) extra+=(--json) ;;
            --force) extra+=(--force) ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for addon check: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli addon-check ${extra[@]+"${extra[@]}"}
}

cmd_addon_components() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name=""
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) extra+=(--json) ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for addon components: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ -n "$addon_name" ]; then
        extra+=(--name="$addon_name")
    fi
    py_cli addon-components ${extra[@]+"${extra[@]}"}
}

_ADDON_TMPFILES=()

# Restore point taken by the last _addon_backup call; empty when there was none.
ADDON_RESTORE_POINT=""

_addon_cleanup() {
    local f
    if [ ${#_ADDON_TMPFILES[@]} -gt 0 ]; then
        for f in ${_ADDON_TMPFILES[@]+"${_ADDON_TMPFILES[@]}"}; do
            [ -f "$f" ] && rm -f "$f"
        done
        _ADDON_TMPFILES=()
    fi
    return 0
}

# Whether the add-on has running containers. $1 add-on name, $2 add-on path.
_addon_running() {
    local ids
    ids="$(_addon_compose ps "$1" "$2" -q 2>/dev/null || true)"
    [ -n "${ids//[$'\r\n']/}" ]
}

# Take a restore point that holds only this add-on's data and leave its id in
# ADDON_RESTORE_POINT. Returns 3 when taking it failed.
#
# cmd_backup ends in `exit`, so it runs in a subshell, and errexit is switched
# on again inside it: a subshell that is part of a `||` or `if` list ignores
# `set -e`, which would let a failed archive step go unnoticed. Status 2 is the
# planner saying the selector matched nothing -- an add-on without volumes or
# data directories -- which is not a reason to refuse the upgrade.
_addon_backup() {
    local addon_name="$1" id_file rc=0
    ADDON_RESTORE_POINT=""
    id_file="$(mktemp)"
    _ADDON_TMPFILES+=("$id_file")
    set +e
    (
        set -e
        cmd_backup --only="addon:$addon_name" --config-dir="$CONFIG_DIR"
        printf '%s' "$LAST_BACKUP_ID" > "$id_file"
    )
    rc=$?
    set -e
    case "$rc" in
        0) ADDON_RESTORE_POINT="$(cat "$id_file")" ;;
        2) warn "Addon $addon_name has no volumes or data directories to back up; no restore point was taken." ;;
        *) return 3 ;;
    esac
}

# Recreate an add-on's containers from the directory it is now registered at.
# --remove-orphans drops the services a newer version no longer has.
# $1 addon name, $2 command for the image check (addon-upgrade, addon-rollback),
# $3 1 for --insecure-images. ADDON_RECREATE_STEP names the step that failed: `images`
# (refused before any container started) or `up`.
ADDON_RECREATE_STEP=""
_addon_recreate() {
    local addon_name="$1" command="${2:-addon-upgrade}" insecure="${3:-0}" addon_path
    addon_path="$(_addon_path "$addon_name")"
    # The images of the version it now points at, before any of them starts; a refusal
    # is a failed recreate, reported with the way back like any other.
    ADDON_RECREATE_STEP=images
    ( _verify_addon_images "$command" "$insecure" "$addon_name" "$addon_path" ) || return 2
    # A version that adds a service account mounts a key folder no realm sync has made yet.
    # Still the step `images`: no container has started when a folder cannot be made.
    py_cli addon-account-folders --name="$addon_name" || return 2
    ADDON_RECREATE_STEP=up
    _addon_switch_certificates "$addon_name"
    info "Recreating addon $addon_name from $addon_path..."
    local up_flags=(-d --remove-orphans)
    if _pull_quietly; then
        up_flags+=(--quiet-pull)
    fi
    _addon_compose up "$addon_name" "$addon_path" ${up_flags[@]+"${up_flags[@]}"}
}

# After `addon upgrade` or `addon rollback` switched add-on $1 to another version and its
# images passed the check: the certificates of the `pki:` request of that version, before
# its containers start again, as `addon start` issues them; the module CA of Mein Bereich
# follows (lib/cli_pki.py). Not after a refused check, which moves the registration back:
# the containers of the old version still run with their certificates. Not fatal: the
# switch is done, and `addon start` or `pki renew` issues them later. An add-on that was
# not running gets them at its `addon start`.
_addon_switch_certificates() {
    if ! py_cli pki-issue; then
        warn "The platform PKI could not issue the certificates of $1 (see above); run"
        warn "'papaia-ctl pki renew' once the cause is fixed."
    fi
}

# Move an installed add-on to another version of itself (a directory of its
# own, see lib/addon_upgrade.py). Everything that can refuse -- the gate, the
# preconditions, a missing value -- happens in `addon-upgrade-plan`, before a
# restore point is taken or a file is written.
cmd_addon_upgrade() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" new_path="" answers_file=""
    local dry_run=0 json=0 no_backup=0 no_restart=0 force=0 assume_yes=0 insecure_images=0
    local accept_unlisted=0 catalog="" accept_names="" delete_roles=0 withheld_ok=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --insecure-images) insecure_images=1 ;;
            --accept-unlisted-images) accept_unlisted=1 ;;
            --path=*) new_path="${1#*=}" ;;
            --catalog=*) catalog="${1#*=}" ;;
            --accept-names=*) accept_names="${1#*=}" ;;
            # Realm roles the new version drops are deleted only with this, or a yes to the
            # question about them; -y is neither.
            --delete-roles) delete_roles=1 ;;
            --answers-file=*) answers_file="${1#*=}" ;;
            # A stage of `papaia-ctl upgrade`: the add-on may stay withheld until its files
            # are confirmed (lib/provenance.py).
            --withheld-ok) withheld_ok=1 ;;
            --dry-run) dry_run=1 ;;
            --json) json=1 ;;
            --no-backup) no_backup=1 ;;
            --no-restart) no_restart=1 ;;
            --force) force=1 ;;
            -y) assume_yes=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ] || { [ -z "$new_path" ] && [ -z "$catalog" ]; }; then
        error "Usage: papaia-ctl addon upgrade <name> (--path=DIR | --catalog=NAME) [--dry-run [--json]] [--no-backup] [--no-restart] [--answers-file=FILE] [--accept-names=HASH] [--delete-roles] [--force] [--insecure-images | --accept-unlisted-images] [-y]"
        exit 2
    fi
    _addon_refuse_delete_without_restart "$delete_roles" "$no_restart"
    if [ -n "$catalog" ] && [ -n "$new_path" ]; then
        error "Give --path or --catalog, not both."
        exit 2
    fi
    if [ "$accept_unlisted" -eq 1 ] && [ "$insecure_images" -eq 1 ]; then
        error "--accept-unlisted-images goes with the image check; --insecure-images skips it."
        exit 2
    fi
    if [ "$json" -eq 1 ] && [ "$dry_run" -eq 0 ]; then
        error "--json only goes with --dry-run."
        exit 2
    fi
    _addon_one_trust_option "$insecure_images"
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _addon_require_own "$addon_name" || exit 2
    local roles_here=0
    _addon_roles_deletable_here "$delete_roles" && roles_here=1
    # One correlation id for the checks, the switch and its outcome in the audit journal.
    _addon_correlation_id
    if [ -n "$catalog" ]; then
        new_path="$(py_cli addon-catalog-path --name="$addon_name" --catalog="$catalog" | tr -d '\r')" || exit 2
    fi

    local -a target=(--name="$addon_name" --path="$new_path")
    [ "$force" -eq 1 ] && target+=(--force)
    # The offer check (Paperless) reads the bill of materials with the same anchor as the
    # image check.
    [ -n "${TEST_TRUST_ANCHOR:-}" ] && target+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
    [ "$accept_unlisted" -eq 1 ] && target+=(--accept-files)
    [ "$withheld_ok" -eq 1 ] && target+=(--withheld-ok)
    local -a correlated=()
    [ -n "$IMAGES_CORRELATION_ID" ] && correlated+=(--correlation-id="$IMAGES_CORRELATION_ID")
    local -a record=(--name="$addon_name" --path="$new_path" ${correlated[@]+"${correlated[@]}"})
    # --accept-unlisted-images: the images of the new version whose repositories the bill of
    # materials does not list are shown and handed to this file by the check; they are
    # recorded only once the add-on is switched (below), so a refused run accepts nothing.
    local pending="" accept_check=()
    if [ "$accept_unlisted" -eq 1 ]; then
        pending="$(mktemp)"
        _ADDON_TMPFILES+=("$pending")
        trap _addon_cleanup EXIT INT TERM
        accept_check=(--accept-unlisted-images --addon="$addon_name" --addon-path="$new_path"
            --pending-file="$pending")
    fi

    if [ "$dry_run" -eq 1 ]; then
        local -a extra=()
        [ "$json" -eq 1 ] && extra+=(--json)
        # The image check the real run makes, before the plan, so the plan reports it
        # (and `blocked` with --json, whose document alone goes to standard output). A
        # dry run writes no audit row: --insecure-images leaves the images unchecked here.
        # Only a check with --test-trust-anchor writes one (ADR 0030: every such check).
        local images=verified
        if [ "$insecure_images" -eq 1 ]; then
            images=not-checked
        elif [ ! -d "$new_path" ]; then
            images=not-checked  # the plan names the missing directory
        elif [ "$accept_unlisted" -eq 0 ] && ! _addon_upgrade_recreates "$addon_name" "$no_restart"; then
            images=not-checked  # nothing is recreated: `addon start` checks them
        elif [ "$json" -eq 1 ]; then
            _addon_upgrade_images "$addon_name" "$new_path" 0 ${accept_check[@]+"${accept_check[@]}"} >&2 ||
                images=refused
        else
            _addon_upgrade_images "$addon_name" "$new_path" 0 ${accept_check[@]+"${accept_check[@]}"} ||
                images=refused
        fi
        extra+=(--images="$images")
        py_cli addon-upgrade-plan ${target[@]+"${target[@]}"} \
            ${correlated[@]+"${correlated[@]}"} ${extra[@]+"${extra[@]}"}
        return 0
    fi

    # The values the new version asks for travel from the plan step to the apply
    # step in a private file, never on a command line.
    local answers_out names_out files_out accepted=""
    answers_out="$(mktemp)"
    names_out="$(mktemp)"
    files_out="$(mktemp)"
    _ADDON_TMPFILES+=("$answers_out" "$names_out" "$files_out")
    trap _addon_cleanup EXIT INT TERM

    # The names of the new version are confirmed with the plan (ADR 0049), before anything
    # changes. `|| exit`: the module stages of `upgrade` call this function where `set -e`
    # does not apply, and a refusal ends here there as well.
    local -a plan_extra=(--answers-out="$answers_out" --names-out="$names_out"
        --files-out="$files_out")
    [ -n "$answers_file" ] && plan_extra+=(--answers-file="$answers_file")
    [ -n "$accept_names" ] && plan_extra+=(--accept-names="$accept_names")
    py_cli addon-upgrade-plan ${target[@]+"${target[@]}"} \
        ${correlated[@]+"${correlated[@]}"} ${plan_extra[@]+"${plan_extra[@]}"} || exit $?
    accepted="$(cat "$names_out")"

    # The images of the new version, before the confirmation, the restore point or any
    # write, as stage 0 of the core's upgrade checks them: a refusal changes nothing. Only
    # when the containers are recreated from the new version (they run, no --no-restart);
    # otherwise the next `addon start` checks them.
    local was_running=0
    _addon_upgrade_recreates "$addon_name" "$no_restart" && was_running=1
    # With --accept-unlisted-images the check runs for an add-on that is down as well: the
    # operator asked for these images to be shown and accepted, and `addon start` has no
    # such option.
    if { [ "$was_running" -eq 1 ] || [ "$accept_unlisted" -eq 1 ]; } &&
            ! _addon_upgrade_images "$addon_name" "$new_path" "$insecure_images" \
                ${accept_check[@]+"${accept_check[@]}"}; then
        py_cli addon-upgrade-record ${record[@]+"${record[@]}"} --outcome=images-refused || true
        error "The images of the new version of $addon_name may not be started. Nothing was changed."
        exit 2
    fi

    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to upgrade without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        if ! confirm "Proceed with the upgrade of $addon_name?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    # The realm roles the new version drops are listed and confirmed before anything
    # changes; they are deleted once the new version is in place.
    local roles_plan
    roles_plan="$(mktemp)"
    _ADDON_TMPFILES+=("$roles_plan")
    if _addon_review_dropped_roles "$addon_name" "$new_path" "$roles_plan" "$delete_roles" \
            "$(( assume_yes || no_restart || ! roles_here ))"; then
        delete_roles=1
    fi

    if [ "$no_backup" -eq 0 ]; then
        info "Creating a restore point of $addon_name..."
        _addon_backup "$addon_name" || {
            error "Could not take a restore point. Nothing was changed."
            exit 3
        }
    else
        warn "--no-backup: no restore point is created beforehand."
    fi

    local -a apply_extra=(--answers-file="$answers_out")
    [ -n "$ADDON_RESTORE_POINT" ] && apply_extra+=(--restore-point="$ADDON_RESTORE_POINT")
    [ -n "$accepted" ] && apply_extra+=(--accept-names="$accepted")
    # The files the plan step showed: the apply step confirms these and no others.
    [ "$accept_unlisted" -eq 1 ] && apply_extra+=(--files-shown="$(cat "$files_out")")
    # The apply step renders the egress attachment of the new version; whether the version
    # before had one is read first (see _egress_follow).
    local egress_had=0
    [ -f "$CONFIG_DIR/overrides/docker-compose.$addon_name.egress.override.yml" ] && egress_had=1
    py_cli addon-upgrade-apply ${target[@]+"${target[@]}"} \
        ${correlated[@]+"${correlated[@]}"} ${apply_extra[@]+"${apply_extra[@]}"} || exit $?
    _core_follow_registry "$insecure_images"

    # The switch is done: the images shown above are accepted for this add-on, added to
    # what the version before was accepted with, so `addon rollback` passes its check. A
    # failure moves the registration back like a refused check.
    if [ -n "$pending" ] && [ -s "$pending" ]; then
        local -a accept=(--addon="$addon_name" --pending-file="$pending" --command=addon-upgrade
            --correlation-id="$IMAGES_CORRELATION_ID")
        [ -n "${TEST_TRUST_ANCHOR:-}" ] && accept+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
        if ! py_cli image-accept ${accept[@]+"${accept[@]}"}; then
            ADDON_RECREATE_STEP=images
            error "The images of the new version of $addon_name could not be accepted."
            [ "$delete_roles" -eq 0 ] || warn "No realm role of $addon_name was deleted."
            _addon_upgrade_failed "$addon_name" "$force" ${record[@]+"${record[@]}"}
        fi
    fi

    if [ "$was_running" -eq 1 ]; then
        if ! _addon_recreate "$addon_name" addon-upgrade "$insecure_images"; then
            [ "$delete_roles" -eq 0 ] || warn "No realm role of $addon_name was deleted."
            _addon_upgrade_failed "$addon_name" "$force" ${record[@]+"${record[@]}"}
        fi
    elif [ "$no_restart" -eq 0 ]; then
        info "Addon $addon_name was not running; start it with 'papaia-ctl addon start $addon_name'."
    fi
    py_cli addon-upgrade-record ${record[@]+"${record[@]}"} --outcome=completed ||
        warn "The outcome of the upgrade could not be written to the audit journal."
    # The egress network, the clients, roles, scopes, key files and networks the new version
    # declares. An add-on that does not run gets them at its `addon start`.
    if [ "$was_running" -eq 1 ]; then
        _egress_follow "$addon_name" "$egress_had"
        _addon_connect_core "$addon_name" "$insecure_images"
    fi
    delete_roles="$(_addon_roles_unused "$addon_name" "$delete_roles" "$was_running")"
    _addon_settle_dropped_roles "$addon_name" "$roles_plan" "$delete_roles" \
        || warn "Not every realm role $addon_name dropped is deleted and recorded; see above."
    if [ -n "$ADDON_RESTORE_POINT" ]; then
        info "Restore point: $ADDON_RESTORE_POINT. 'papaia-ctl addon rollback $addon_name --restore-data --identity=FILE' goes back to it, data included (FILE: the backup key of a recipient)."
    fi
    _me_web_reload_module_ca
    success "addon upgrade complete: $addon_name"
}

# --delete-roles ($1) does not go with --no-restart ($2): containers that run keep the old
# version, which uses the roles the new one drops.
_addon_refuse_delete_without_restart() {
    if [ "$1" -eq 1 ] && [ "$2" -eq 1 ]; then
        error "--delete-roles does not go with --no-restart: running containers keep the old"
        error "version, which uses the roles to be deleted. Nothing was changed."
        exit 2
    fi
}

# Whether dropped roles can be deleted on this installation ($1 = 1 with --delete-roles,
# which is refused where they cannot): in a distributed installation the containers of an
# add-on run on its node and are not recreated here, so they may still use the roles.
_addon_roles_deletable_here() {
    local mode
    mode="$(_topology_mode 2>/dev/null)" || mode=unknown
    [ "$mode" != single ] || return 0
    if [ "$1" -eq 1 ]; then
        error "--delete-roles needs a single-host installation: elsewhere the add-on's containers"
        error "run on a node and may still use the roles. Nothing was changed."
        exit 2
    fi
    return 1
}

# Print 1 where the roles of add-on $1 confirmed for deletion ($2 = 1) are unused: its
# containers were recreated from the new version ($3 = 1), or docker says that none of its
# project runs. Any doubt prints 0, so the roles stay.
_addon_roles_unused() {
    local project ids
    if [ "$2" -ne 1 ]; then echo 0; return 0; fi
    if [ "$3" -eq 1 ]; then echo 1; return 0; fi
    if project="$(_addon_project "$1")" &&
        ids="$(docker ps -q --filter "label=com.docker.compose.project=$project")" &&
        [ -z "${ids//[$'\r\n']/}" ]; then
        echo 1
        return 0
    fi
    warn "Containers of $1 may still run the version before; its dropped realm roles stay."
    echo 0
}

# The same after `rollback --restore-data` ($2 = 1 for confirmed roles), where the restore
# took add-on $1 down and started it from the version at $3, also when it was stopped
# before. Print 1 only where every archive was restored and no container of a service
# runs that this version does not have: the restore's `down` leaves those.
_addon_roles_after_restore() {
    if [ "$2" -ne 1 ]; then echo 0; return 0; fi
    if [ "${RESTORE_RESULT:-}" != ok ]; then
        warn "The data of $1 was not restored completely; its dropped realm roles stay."
    elif _addon_only_services_of "$1" "$3"; then
        echo 1
        return 0
    else
        warn "Containers of $1 that the restore did not replace may still run; its dropped realm roles stay."
    fi
    echo 0
}

# Whether every running container of add-on $1 belongs to a service of the version at $2.
# What cannot be told counts as not.
_addon_only_services_of() {
    local project running known service
    project="$(_addon_project "$1")" &&
        running="$(docker ps --filter "label=com.docker.compose.project=$project" \
            --format '{{.Label "com.docker.compose.service"}}')" || return 1
    running="${running//$'\r'/}"
    [ -n "${running//$'\n'/}" ] || return 0
    known="$(_addon_compose config "$1" "$2" --services)" || return 1
    known="${known//$'\r'/}"
    while IFS= read -r service; do
        grep -Fxq -- "$service" <<< "$known" || return 1
    done <<< "$running"
}

# List the realm roles the version at $2 of add-on $1 no longer declares, with their
# assignments, and decide about them (lib/addon_dropped_roles.py). $3 = plan file, $4 = 1
# with --delete-roles, $5 = 1 where no question is asked. Returns 0 when they are to be
# deleted (--delete-roles, or a yes on a terminal) and 1 when they stay.
_addon_review_dropped_roles() {
    local addon_name="$1" path="$2" plan="$3" delete="$4" quiet="$5" rc=0
    local -a flags=(--name="$addon_name" --path="$path" --plan-file="$plan")
    [ "$delete" -eq 1 ] && flags+=(--delete-roles)
    py_cli addon-dropped-roles-review ${flags[@]+"${flags[@]}"} || rc=$?
    case "$rc" in
        0) ;;
        # 11: the roles cannot be listed now, so nobody is asked about them, and a
        # deletion that was asked for has nothing to take.
        11)
            if [ "$delete" -eq 1 ]; then
                error "--delete-roles needs the list of the roles $addon_name drops, which cannot be had now. Nothing was changed."
                info "Run the command without --delete-roles to go on and keep the roles."
                exit 2
            fi
            ;;
        10)
            if [ "$delete" -eq 0 ] && [ "$quiet" -eq 0 ] && is_tty \
                && confirm "Delete these realm roles and their assignments afterwards? This cannot be undone; neither the restore point nor 'addon rollback' brings the assignments back." "N"; then
                delete=1
            fi
            ;;
        *)
            [ "$delete" -eq 0 ] || exit "$rc"
            warn "The realm roles $addon_name drops could not be listed; none is deleted."
            ;;
    esac
    [ "$delete" -eq 1 ]
}

# Once the new version is in place: delete the confirmed roles, or say that they stay.
# $1 = addon name, $2 = plan file, $3 = 1 to delete
_addon_settle_dropped_roles() {
    local -a flags=(--name="$1" --plan-file="$2")
    local rc=0
    if [ -s "$2" ]; then  # the review found roles that are dropped
        if [ "$3" -eq 1 ]; then flags+=(--delete-roles); fi
        py_cli addon-dropped-roles-settle ${flags[@]+"${flags[@]}"} || rc=$?
    fi
    rm -f "$2"
    return "$rc"
}

# The correlation id of one add-on command: the one the banner of --test-trust-anchor names
# (lib/sh/trust.sh), otherwise a new one.
_addon_correlation_id() {
    if [ -n "${TEST_TRUST_ANCHOR:-}" ] && [ -n "$IMAGES_CORRELATION_ID" ]; then
        return 0
    fi
    IMAGES_CORRELATION_ID="$(py_cli new-correlation-id)"
}

# --insecure-images ($1 is 1) and --test-trust-anchor exclude each other. The image check
# says so too, but a run that recreates no container has none.
_addon_one_trust_option() {
    [ "$1" -eq 1 ] && [ -n "${TEST_TRUST_ANCHOR:-}" ] || return 0
    error "--test-trust-anchor does not go with --insecure-images."
    exit 2
}

# Whether `addon upgrade` of add-on $1 recreates its containers ($2 1 for --no-restart):
# they run now. An add-on that is not registered (the plan refuses it) recreates nothing.
_addon_upgrade_recreates() {
    local addon_name="$1" no_restart="$2" old_path
    [ "$no_restart" -eq 0 ] || return 1
    old_path="$(_addon_path "$addon_name" 2>/dev/null)" || return 1
    [ -n "$old_path" ] || return 1
    _addon_running "$addon_name" "$old_path"
}

# The image check of the new version of add-on $1 at $2 before the add-on is switched to it
# ($3 1 for --insecure-images). Returns 2 when an image may not start.
_addon_upgrade_images() {
    local name="$1" path="$2" insecure="$3"
    shift 3
    ( ADDON_IMAGES_BEFORE_SWITCH=1 _verify_addon_images addon-upgrade "$insecure" "$name" "$path" "$@" )
}

# The containers of add-on $1 could not be recreated from the version it was just
# switched to ($2 1 for --force, the rest the flags of `addon-upgrade-record`); exits 3. When the image check refused (nothing of the
# new version started: an image depends on a value the upgrade wrote), the registration
# goes back to the version the containers still run. When `up` failed, containers of the
# new version may have started and changed data, so the way back stays the operator's
# (with or without --restore-data); a retry with the same --path keeps the version to go
# back to (lib/addon_upgrade.py). The outcome is one audit row either way.
_addon_upgrade_failed() {
    local addon_name="$1" force="$2"
    shift 2
    local -a record=("$@") back=(--name="$addon_name")
    [ "$force" -eq 1 ] && back+=(--force)
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        back+=(--test-trust-anchor="$TEST_TRUST_ANCHOR" --correlation-id="$IMAGES_CORRELATION_ID")
    fi
    error "The containers of $addon_name could not be recreated from the new version."
    if [ "$ADDON_RECREATE_STEP" = images ]; then
        if py_cli addon-rollback-apply --automatic ${back[@]+"${back[@]}"}; then
            _core_follow_registry
            py_cli addon-upgrade-record ${record[@]+"${record[@]}"} --outcome=rolled-back || true
            error "No container of the new version was started; $addon_name was moved back to the"
            error "version its containers still run. Its data was not touched."
            exit 3
        fi
        error "Moving $addon_name back to the old version failed as well."
    fi
    # The hint names `addon rollback` only where the names do not close that way.
    local way_back=0
    py_cli addon-way-back --name="$addon_name" || way_back=$?
    py_cli addon-upgrade-record ${record[@]+"${record[@]}"} --outcome=recreate-failed || true
    if [ "$way_back" -eq 10 ]; then
        error "Nothing was rolled back, and 'addon rollback' cannot go back to the old version (see"
        error "above). Fix the cause and run 'addon upgrade $addon_name' again with the same --path."
    else
        error "Nothing was rolled back. To go back to the old version: papaia-ctl addon rollback $addon_name"
    fi
    exit 3
}

# One step back: repoint the add-on at the version it had before the last
# upgrade. The data is only touched with --restore-data, which restores the
# restore point that the upgrade took (restore-scoped: it cannot replace the
# configuration directory).
cmd_addon_rollback() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" accept_names=""
    local restore_data=0 no_restart=0 force=0 assume_yes=0 insecure_images=0 delete_roles=0
    local identity=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --insecure-images) insecure_images=1 ;;
            --restore-data) restore_data=1 ;;
            --identity=*)
                identity="${1#*=}"
                if [ -z "$identity" ]; then
                    error "--identity needs a key file or - (the key on standard input)."
                    exit 2
                fi
                ;;
            --accept-names=*) accept_names="${1#*=}" ;;
            --delete-roles) delete_roles=1 ;;
            --no-restart) no_restart=1 ;;
            --force) force=1 ;;
            -y) assume_yes=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon rollback <name> [--restore-data [--identity=FILE|-]] [--no-restart] [--accept-names=HASH] [--delete-roles] [--force] [--insecure-images] [-y]"
        exit 2
    fi
    _addon_refuse_delete_without_restart "$delete_roles" "$no_restart"
    if [ "$restore_data" -eq 1 ] && [ "$no_restart" -eq 1 ]; then
        error "--restore-data replaces the add-on's volumes, which needs its containers down; it cannot be combined with --no-restart."
        exit 2
    fi
    if [ -n "$identity" ] && [ "$restore_data" -eq 0 ]; then
        error "--identity opens the restore point and goes with --restore-data."
        exit 2
    fi
    if [ "$identity" = "-" ] && [ "$assume_yes" -eq 0 ]; then
        error "--identity=- reads the key from standard input, which then cannot answer"
        error "the confirmation. Add -y to confirm the rollback, or pass --identity=FILE."
        exit 2
    fi
    _addon_one_trust_option "$insecure_images"
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _addon_require_own "$addon_name" || exit 2
    # `restore` refuses it there too, but only after the add-on went back a version.
    if [ -n "$identity" ]; then
        local mode
        mode="$(_topology_mode)" || exit 3
        if [ "$mode" = "distributed" ]; then
            error "--identity is not available in a distributed installation yet."
            exit 2
        fi
    fi
    local roles_here=0
    _addon_roles_deletable_here "$delete_roles" && roles_here=1

    local -a target=(--name="$addon_name")
    [ "$force" -eq 1 ] && target+=(--force)
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        target+=(--test-trust-anchor="$TEST_TRUST_ANCHOR" --correlation-id="$IMAGES_CORRELATION_ID")
    fi

    local plan from="" to="" to_path="" restore_point="" accepted="" key value
    local -a names=()
    [ -n "$accept_names" ] && names=(--accept-names="$accept_names")
    plan="$(py_cli addon-rollback-plan ${target[@]+"${target[@]}"} ${names[@]+"${names[@]}"} | tr -d '\r')"
    while IFS=$'\t' read -r key value; do
        case "$key" in
            FROM) from="$value" ;;
            TO) to="$value" ;;
            PATH) to_path="$value" ;;
            RESTORE_POINT) restore_point="$value" ;;
            NAMES) accepted="$value" ;;
        esac
    done <<< "$plan"

    local key_text=""
    if [ "$restore_data" -eq 1 ]; then
        if [ -z "$restore_point" ]; then
            error "No restore point was recorded for the last upgrade of $addon_name (it ran with --no-backup, or the add-on has no data)."
            error "Run without --restore-data to go back to the old version only."
            exit 2
        fi
        # Fails here, not after the add-on has been repointed, when the restore
        # point was pruned or deleted in the meantime or the key does not open it. The key is
        # read once and stays in this process, as in cmd_restore.
        if [ -n "$identity" ]; then
            key_text="$(py_cli backup-identities --identity="$identity")" || exit 2
            printf '%s\n' "$key_text" | py_cli restore-resolve --restore-point="$restore_point" \
                --only="addon:$addon_name" --identity=- >/dev/null
        else
            py_cli restore-resolve --restore-point="$restore_point" --only="addon:$addon_name" >/dev/null
        fi
    fi

    info "Rolling $addon_name back from ${from:-unknown} to ${to:-unknown} ($to_path)."
    if [ "$restore_data" -eq 1 ]; then
        warn "Its data is reset to restore point $restore_point: whatever the add-on wrote since is lost."
    else
        info "Its data is not touched; the volumes keep what the newer version wrote."
        [ -n "$restore_point" ] && info "Add --restore-data --identity=FILE to reset them to restore point $restore_point."
    fi
    if [ "$assume_yes" -eq 0 ]; then
        if ! is_tty; then
            error "Refusing to roll back without confirmation. Re-run with -y in non-interactive contexts."
            exit 2
        fi
        if ! confirm "Proceed with the rollback of $addon_name?" "N"; then
            error "Aborted."
            exit 3
        fi
    fi

    local was_running=0 old_path
    old_path="$(_addon_path "$addon_name")"
    if [ "$no_restart" -eq 0 ] && _addon_running "$addon_name" "$old_path"; then
        was_running=1
    fi

    # The realm roles the previous version does not have, as for an upgrade.
    local roles_plan
    roles_plan="$(mktemp)"
    _ADDON_TMPFILES+=("$roles_plan")
    trap _addon_cleanup EXIT
    if _addon_review_dropped_roles "$addon_name" "$to_path" "$roles_plan" "$delete_roles" \
            "$(( assume_yes || no_restart || ! roles_here ))"; then
        delete_roles=1
    fi

    # The apply step renders the egress attachment of the old version; whether the version
    # before had one is read first (see _egress_follow).
    local egress_had=0
    [ -f "$CONFIG_DIR/overrides/docker-compose.$addon_name.egress.override.yml" ] && egress_had=1
    names=()
    [ -n "$accepted" ] && names=(--accept-names="$accepted")
    py_cli addon-rollback-apply ${target[@]+"${target[@]}"} ${names[@]+"${names[@]}"}
    _core_follow_registry "$insecure_images"

    if [ "$restore_data" -eq 1 ]; then
        # Brings the add-on down, restores its volumes and starts it again from
        # the directory it is registered at now, with the certificates of that version.
        _addon_switch_certificates "$addon_name"
        local -a restore_flags=(--only="addon:$addon_name" --restore-point="$restore_point"
            --config-dir="$CONFIG_DIR" -y)
        [ "$insecure_images" -eq 1 ] && restore_flags+=(--insecure-images)
        # shellcheck disable=SC2034  # read by cmd_restore (backup.sh)
        RESTORE_TRIGGER="rollback"
        if [ -n "$key_text" ]; then
            # Not a pipe: the restore would run in a subshell and its result be lost.
            cmd_restore_scoped ${restore_flags[@]+"${restore_flags[@]}"} --identity=- \
                < <(printf '%s\n' "$key_text")
        else
            cmd_restore_scoped ${restore_flags[@]+"${restore_flags[@]}"}
        fi
        _egress_follow "$addon_name" "$egress_had"
        _addon_connect_core "$addon_name" "$insecure_images"
    elif [ "$was_running" -eq 1 ]; then
        if ! _addon_recreate "$addon_name" addon-rollback "$insecure_images"; then
            error "The containers of $addon_name could not be recreated from the old version."
            _addon_settle_dropped_roles "$addon_name" "$roles_plan" 0 || true
            exit 3
        fi
        _egress_follow "$addon_name" "$egress_had"
        _addon_connect_core "$addon_name" "$insecure_images"
    fi
    if [ "$restore_data" -eq 1 ]; then
        delete_roles="$(_addon_roles_after_restore "$addon_name" "$delete_roles" "$to_path")"
    else
        delete_roles="$(_addon_roles_unused "$addon_name" "$delete_roles" "$was_running")"
    fi
    _addon_settle_dropped_roles "$addon_name" "$roles_plan" "$delete_roles" \
        || warn "Not every realm role $addon_name dropped is deleted and recorded; see above."
    _me_web_reload_module_ca
    if [ "$restore_data" -eq 1 ] && [ -n "${_ERASURE_PROBLEM:-}" ]; then
        error "$addon_name is rolled back, but $_ERASURE_PROBLEM (see above);"
        error "run 'papaia-ctl person verify-erasures'."
        exit 3
    fi
    success "addon rollback complete: $addon_name"
}

cmd_addon_list() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) extra+=(--json) ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for addon list: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli addon-list ${extra[@]+"${extra[@]}"}
}

# Runs the clean-up action an add-on marks with `on_uninstall: true`, as
# `docker compose run --rm <service> <args>` in its project like `addon run`, while the
# add-on is still installed: it removes what the add-on wrote outside its own volumes,
# for instance records in other add-ons, which `down -v` cannot reach. A failure stops
# the uninstall before anything is removed (exit 3), so the action is still there to be
# retried; with $3 = 1 (--force) it warns and the uninstall goes on. Like `addon run` it
# needs a single host: a distributed installation is refused up front (exit 2), and
# --force uninstalls without the action there too.
# $1 add-on name, $2 add-on path, $3 1 for --force
_addon_run_uninstall_action() {
    local addon_name="$1" addon_path="$2" force="$3"
    local spec_file
    spec_file="$(mktemp)"
    # Not a process substitution: py_cli's exit 2 (malformed actions) must stop here.
    if ! py_cli addon-uninstall-action --name="$addon_name" > "$spec_file"; then
        rm -f "$spec_file"
        if [ "$force" -eq 1 ]; then
            warn "--force: uninstalling $addon_name without its clean-up action."
            return 0
        fi
        error "Cannot tell which clean-up action addon $addon_name declares. Nothing was removed."
        error "Fix its manifest, or re-run with --force to uninstall it without the clean-up action."
        exit 2
    fi
    local -a spec=()
    local part
    while IFS= read -r -d '' part; do
        spec+=("$part")
    done < "$spec_file"
    rm -f "$spec_file"
    [ "${#spec[@]}" -ge 2 ] || return 0
    local action="${spec[0]}"
    local mode
    mode="$(_topology_mode 2>/dev/null)" || mode="unknown"
    if [ "$mode" = "distributed" ]; then
        if [ "$force" -eq 1 ]; then
            warn "Addon $addon_name declares the clean-up action '$action', which a distributed installation cannot run."
            warn "--force: uninstalling without it. What it would have removed stays where the add-on wrote it."
            return 0
        fi
        error "Addon $addon_name declares the clean-up action '$action'. It runs as 'docker compose run' in the add-on's project, which a distributed installation cannot do. Nothing was removed."
        error "--force uninstalls it without the clean-up action and leaves what the action would have removed where the add-on wrote it."
        exit 2
    fi
    info "Running clean-up action '$action' of addon $addon_name (service ${spec[1]})..."
    local rc=0
    _addon_compose run "$addon_name" "$addon_path" --rm "${spec[@]:1}" || rc=$?
    [ "$rc" -eq 0 ] && return 0
    if [ "$force" -eq 1 ]; then
        warn "Clean-up action '$action' of addon $addon_name failed (exit status $rc)."
        warn "--force: uninstalling anyway. What the action did not remove stays where the add-on wrote it."
        return 0
    fi
    error "Clean-up action '$action' of addon $addon_name failed (exit status $rc). Nothing was removed."
    # `addon run` refuses an add-on that `addon remove` deactivated; the uninstall itself
    # runs the action again.
    if _addon_is_active "$addon_name"; then
        error "Fix the cause and run the uninstall again; 'papaia-ctl addon run $addon_name $action' retries the action alone."
    else
        error "Fix the cause and run the uninstall again, which runs the action first."
    fi
    error "--force uninstalls anyway and leaves what the action did not remove where the add-on wrote it."
    exit 3
}

# Whether the add-on is registered and active (`addon remove` deactivates it). $1 name
_addon_is_active() {
    local name
    while IFS= read -r name; do
        [ "${name%$'\r'}" = "$1" ] && return 0
    done < <(py_cli active-addons 2>/dev/null)
    return 1
}

# Whether the add-on currently contributes LibreChat agents or prompts: the last render
# put them into $CONFIG_DIR/ai/librechat/addon-{agents,prompts}/ as <addon>__<file>.
_addon_has_chat_content() {
    local dir
    for dir in addon-agents addon-prompts; do
        compgen -G "$CONFIG_DIR/ai/librechat/$dir/${1}__*" >/dev/null && return 0
    done
    return 1
}

# Take the add-on $1 at $2 down and delete its volumes, also those `down -v` leaves
# (_purge_plan and _purge_volumes in lifecycle.sh). While one has to stay, `down` runs
# without -v, which could delete it; the anonymous volumes go with the containers. Returns 3
# when nothing was done or a volume is left. In a distributed installation the volumes stay
# on the node, as _addon_compose says.
_addon_down_purge() {
    local addon_name="$1" addon_path="$2" mode plan
    mode="$(_topology_mode)" || return 3
    if [ "$mode" = "distributed" ]; then
        _addon_compose down "$addon_name" "$addon_path" -v < /dev/null
        return
    fi
    if ! plan="$(_purge_plan --name="$addon_name")"; then
        error "Cannot tell which volumes belong to addon $addon_name (see above). None was removed."
        return 3
    fi
    if _purge_spares "$plan"; then
        _addon_compose rm "$addon_name" "$addon_path" --stop --force --volumes < /dev/null \
            || warn "The anonymous volumes of addon $addon_name were not removed."
        _addon_compose down "$addon_name" "$addon_path" < /dev/null || return
    else
        _addon_compose down "$addon_name" "$addon_path" -v < /dev/null || return
    fi
    _purge_volumes --name="$addon_name"
}

# The topmost folders in the config bundle of add-on $1 that this account cannot delete, one
# per NUL: a step of the add-on wrote into them as root, for one into the `keys` folder of
# its `client_keys`, which the container engine makes for root. An empty one needs only its
# parent.
_addon_foreign_folders() {
    local bundle="$CONFIG_DIR/addons/$1"
    [ -d "$bundle" ] && [ ! -L "$bundle" ] || return 0
    find "$bundle" -type d \( ! -exec test -r {} \; -o ! -exec test -x {} \; \
        -o ! -empty ! -exec test -w {} \; \) -print0 -prune 2>/dev/null || true
}

# Deletes those folders of add-on $1 the way they were written: as root in a short-lived
# container that mounts the bundle. With $2 = check it deletes nothing and only finds out
# whether that will work. Returns 1 when it does not, and names the command that hands the
# folders over. The folders are never handed over while the add-on may run again: its steps
# without capabilities write into them only as long as they are root's.
_addon_delete_foreign_folders() {
    local bundle="$CONFIG_DIR/addons/$1" step="$2" physical folder rc=0
    local -a folders=() targets=()
    while IFS= read -r -d '' folder; do
        folders+=("$folder")
        targets+=("/target${folder#"$bundle"}")
    done < <(_addon_foreign_folders "$1")
    [ "${#folders[@]}" -gt 0 ] || return 0

    physical="$(_physical_path "$bundle")" || physical=""
    # The bundle itself is not deleted here: its settings are read until the entry is gone.
    if [ -z "$physical" ] || [ "${targets[0]}" = /target ]; then
        rc=1
    elif [ "$step" = check ]; then
        # shellcheck disable=SC2016  # expanded by the shell in the container
        _docker_run --network none -v "$(_docker_hostpath "$physical"):/target" "$BACKUP_IMAGE" \
            sh -c 'for d in "$@"; do [ -w "$d" ] || exit 1; done' sh \
            ${targets[@]+"${targets[@]}"} || rc=1
    else
        info "Some folders in $bundle belong to root (written by containers); deleting them through a container..."
        _docker_run --network none -v "$(_docker_hostpath "$physical"):/target" "$BACKUP_IMAGE" \
            rm -rf -- ${targets[@]+"${targets[@]}"} || rc=1
    fi
    [ "$rc" -ne 0 ] || return 0
    error "These folders of addon $1 belong to another account, and a container cannot delete them:"
    for folder in ${folders[@]+"${folders[@]}"}; do
        error "  $folder"
    done
    error "Hand them over, then run the command again:"
    error "  sudo chown -R $(id -u):$(id -g)$(printf " '%s'" ${folders[@]+"${folders[@]}"})"
    return 1
}

cmd_addon_uninstall() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" purge_data=0 force=0 delete_roles=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            # --clean-up is the older name of --purge-data.
            --purge-data|--clean-up) purge_data=1 ;;
            --force) force=1 ;;
            # Without a terminal the add-on's realm roles are deleted only with this.
            --delete-roles) delete_roles=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon uninstall <name> [--purge-data] [--delete-roles] [--force]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _addon_refuse_while_required "$addon_name" "$force"
    local leftover=0
    py_cli addon-leftover --name="$addon_name" || leftover=$?
    case "$leftover" in
        0) ;;
        10)
            if [ "$purge_data" -eq 1 ]; then
                warn "$addon_name is uninstalled already: --purge-data does nothing now. Its volumes stay,"
                warn "and 'papaia-ctl addon forget $addon_name' removes its settings."
            fi
            _addon_uninstall_leftover "$addon_name" "$delete_roles"; return ;;
        *) exit "$leftover" ;;
    esac
    _addon_require_own "$addon_name" || exit 2
    local addon_path
    addon_path="$(_addon_path "$addon_name")"
    if [ "$purge_data" -eq 1 ] && ! _addon_delete_foreign_folders "$addon_name" check; then
        error "Nothing was removed."
        exit 3
    fi
    # The add-on's realm roles are listed and confirmed before anything is removed.
    local roles_plan
    roles_plan="$(mktemp)"
    if _addon_review_roles "$addon_name" "$roles_plan" "$delete_roles"; then
        delete_roles=1
    fi
    # Only --purge-data deletes the add-on's own data, and only then does the clean-up
    # action it marks with `on_uninstall: true` run first. Without it the data stays for
    # a later install, and so does what the add-on wrote elsewhere.
    if [ "$purge_data" -eq 1 ]; then
        _addon_run_uninstall_action "$addon_name" "$addon_path" "$force"
    fi
    local chat_content=0
    _addon_has_chat_content "$addon_name" && chat_content=1
    # The project is read now: the entry that records it goes with `addon-uninstall`, and the
    # networks the add-on left behind are found by it (see _addon_release_networks).
    local addon_project=""
    addon_project="$(_addon_project "$addon_name")" || addon_project=""
    info "Removing containers and networks of addon $addon_name..."
    if [ "$purge_data" -eq 1 ]; then
        # Before the entry goes: a second run then still knows what belongs to the add-on.
        local purged=0
        _addon_down_purge "$addon_name" "$addon_path" || purged=$?
        if [ "$purged" -ne 0 ]; then
            rm -f "$roles_plan"
            error "Addon $addon_name is not uninstalled: not all of its data is deleted. Run the same"
            error "command again after that; --force goes on when its clean-up action fails without"
            error "the data. 'addon uninstall $addon_name' without --purge-data leaves the volumes."
            exit "$purged"
        fi
        if ! _addon_delete_foreign_folders "$addon_name" delete; then
            rm -f "$roles_plan"
            error "Addon $addon_name is not uninstalled: its volumes are deleted, its settings are not."
            exit 3
        fi
    else
        _addon_compose down "$addon_name" "$addon_path"
    fi
    local -a uninstall_flags=(--name="$addon_name")
    [ "$purge_data" -eq 1 ] && uninstall_flags+=(--purge-data)
    py_cli addon-uninstall ${uninstall_flags[@]+"${uninstall_flags[@]}"}
    # Before its names are dropped below: the registry must not keep a client of it.
    _core_follow_registry
    # What was accepted for it outside the bill of materials goes with it (audited). The
    # add-on is gone by now, so a file that cannot be updated is reported, not a failure.
    if ! py_cli image-accept --addon="$addon_name" --forget; then
        warn "Addon $addon_name is uninstalled, but its accepted images could not be removed from"
        warn "$CONFIG_DIR/trust/accepted-images.json, or the confirmation of its files from"
        warn "$CONFIG_DIR/security/addon-files-confirmed.json. Repair or remove the file; what is"
        warn "left in it applies only if an add-on named $addon_name is installed again."
    fi
    if [ "$chat_content" -eq 1 ]; then
        _librechat_sync_addon_content "$addon_name"
    fi
    _addon_uninstall_sync "$addon_name"
    _addon_settle_roles "$addon_name" "$roles_plan" "$delete_roles" \
        || warn "Not everything of $addon_name in the realm is dealt with; see above."
    _addon_release_networks "$addon_name" "$addon_project"
    _docker_gate_refresh "$addon_name" uninstall
    if [ "$purge_data" -eq 0 ]; then
        info "The settings ($CONFIG_DIR/addons/$addon_name/) and the volumes of $addon_name are kept;"
        info "a later 'addon install' uses them again."
    fi
    success "addon uninstall complete: $addon_name"
}

# List the realm roles `addon uninstall` would delete, with their assignments, and decide about
# them (lib/addon_forget.py). Returns 0 when they are to be deleted (--delete-roles, or a yes on
# a terminal) and 1 when they stay. $1 = addon name, $2 = plan file, $3 = 1 with --delete-roles
_addon_review_roles() {
    local addon_name="$1" plan="$2" delete="$3" rc=0
    py_cli join-stack-network || true
    py_cli addon-roles-review --name="$addon_name" --plan-file="$plan" || rc=$?
    case "$rc" in
        0) ;;
        # 11: the roles cannot be listed now, so nobody is asked about them, and a
        # deletion that was asked for has nothing to take.
        11)
            if [ "$delete" -eq 1 ]; then
                rm -f "$plan"
                error "--delete-roles needs the list of the realm roles of $addon_name, which cannot be had now. Nothing was changed."
                info "Run the command without --delete-roles to go on and keep the roles; they can be deleted later."
                exit 2
            fi
            ;;
        10)
            if [ "$delete" -eq 0 ] && is_tty \
                && confirm "Delete these realm roles and their assignments? This cannot be undone." "N"; then
                delete=1
            fi
            ;;
        *) rm -f "$plan"; exit "$rc" ;;
    esac
    [ "$delete" -eq 1 ]
}

# After the realm sync: remove the imported clients, delete the confirmed roles, record what
# stays and drop what the core recorded about the add-on's names. $1 = addon name, $2 = plan file, $3 = 1 to delete
_addon_settle_roles() {
    local -a settle_flags=(--name="$1" --plan-file="$2")
    local rc=0
    if [ "$3" -eq 1 ]; then
        settle_flags+=(--delete-roles)
    fi
    py_cli join-stack-network || true
    py_cli addon-roles-settle ${settle_flags[@]+"${settle_flags[@]}"} || rc=$?
    rm -f "$2"
    return "$rc"
}

# An uninstalled add-on whose name is still held: only realm roles and imported clients can
# be left to delete.
# $1 = addon name, $2 = 1 with --delete-roles
_addon_uninstall_leftover() {
    local addon_name="$1" delete="$2" plan
    plan="$(mktemp)"
    info "Addon $addon_name is uninstalled and its name is still held."
    if _addon_review_roles "$addon_name" "$plan" "$delete"; then
        delete=1
    fi
    _addon_uninstall_sync "$addon_name"
    _addon_settle_roles "$addon_name" "$plan" "$delete"
}

# `papaia-ctl addon forget <name>`: release the name an uninstalled add-on still holds, once the
# realm holds nothing of it, and remove its settings (lib/addon_forget.py).
cmd_addon_forget() {
    local config_dir="$DEFAULT_CONFIG_DIR" addon_name="" yes=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -y|--yes) yes=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option: $1"; exit 2 ;;
            *) addon_name="$1" ;;
        esac
        shift
    done
    if [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon forget <name> [-y]"
        exit 2
    fi
    CONFIG_DIR="$config_dir"
    _require_setup_done
    _complete_name_restore || exit 2
    py_cli join-stack-network || true
    local rc=0
    py_cli addon-forget --name="$addon_name" || rc=$?
    # 10: it may be released once confirmed; anything else is done or refused.
    [ "$rc" -eq 10 ] || return "$rc"
    # As for `uninstall --purge-data`: folders of root in its settings (`keys`).
    if ! _addon_delete_foreign_folders "$addon_name" check; then
        error "Nothing was changed; the name $addon_name is still held."
        exit 3
    fi
    if [ "$yes" -eq 0 ]; then
        if ! is_tty; then
            error "Nothing was changed. Without a terminal, confirm with -y."
            exit 2
        fi
        if ! confirm "Release the name '$addon_name'? This cannot be undone." "N"; then
            info "Nothing was changed."
            return 0
        fi
    fi
    if ! _addon_delete_foreign_folders "$addon_name" delete; then
        error "The name $addon_name is still held and the rest of its settings is still there."
        exit 3
    fi
    py_cli addon-forget --name="$addon_name" --apply
}

# The containers or networks ($1 = container or network) of Compose project $2, one
# `id<TAB>name` per line. Fails when Docker does not list them: that is never "none".
_project_listing() {
    local kind="$1" project="$2" label="com.docker.compose.project" listing owner id name
    if [ "$kind" = "container" ]; then
        listing="$(docker ps --all --filter "label=$label=$project" \
            --format "{{.Label \"$label\"}}"$'\t'"{{.ID}}"$'\t'"{{.Names}}" < /dev/null)" || return 1
    else
        listing="$(docker network ls --filter "label=$label=$project" \
            --format "{{.Label \"$label\"}}"$'\t'"{{.ID}}"$'\t'"{{.Name}}" < /dev/null)" || return 1
    fi
    while IFS=$'\t' read -r owner id name; do
        # Filtered by the label already; checked again, so nothing of another project gets
        # through even if the filter was not applied.
        if [ "$owner" = "$project" ] && [ -n "$id" ]; then
            printf '%s\t%s\n' "$id" "$name"
        fi
    done <<< "${listing//$'\r'/}"
    return 0
}

# Remove the networks $2 of Compose project $1, the lines of `_project_listing network`. No
# container is disconnected, and Docker refuses a network that a running one uses. What stays
# is in _NETWORKS_LEFT, one `name<TAB>containers on it` per line.
_NETWORKS_LEFT=""
_remove_networks() {
    local project="$1" rows="$2" id name holders
    _NETWORKS_LEFT=""
    while IFS=$'\t' read -r id name; do
        [ -n "$id" ] || continue
        if docker network rm "$id" < /dev/null > /dev/null; then
            info "Removed network $name of project $project."
            continue
        fi
        holders="$(docker network inspect \
            --format '{{range .Containers}}{{.Name}} {{end}}' "$id" < /dev/null)" || holders=""
        holders="${holders%"${holders##*[![:space:]]}"}"
        _NETWORKS_LEFT+="$name"$'\t'"$holders"$'\n'
    done <<< "$rows"
}

# Core services that joined a network of the add-on keep it after the add-on's own `down`
# ("Resource is still in use"), so the network stays, with the range it took from
# PAPAIA_SUBNET_POOL, and the next `start` refuses because the network no longer belongs to a
# project of this installation (#768, #822). The add-on is deregistered by now and its
# overrides are gone, so nothing joins the networks again: every network that still carries
# the add-on's Compose project label is freed and removed.
# - A container of the core project, running or stopped, is detached from it (`docker
#   network disconnect`); it keeps running, and a later recreate no longer joins the network.
#   A stopped leftover of the add-on itself is detached the same way.
# - A network that another project's container still uses (another add-on's, or one that is
#   not a Compose container at all) is kept and named, with the command that removes it.
# Nothing without the add-on's label is touched. Nothing here fails the uninstall, which is
# done: what could not be removed is named. On a distributed installation the add-on runs on
# a node, which this host's Docker does not see, so it is left alone.
# $1 = add-on name, $2 = its Compose project (read before `addon-uninstall`; may be empty)
_addon_release_networks() {
    local addon_name="$1" project="${2:-}" mode core_project
    [ -n "$project" ] || return 0
    mode="$(_topology_mode)" || return 0
    [ "$mode" = "distributed" ] && return 0
    core_project="$(_addon_core_project)"
    local label="com.docker.compose.project=$project" listing owner net
    if ! listing="$(docker network ls --filter "label=$label" \
            --format "{{.Label \"com.docker.compose.project\"}}"$'\t'"{{.Name}}")"; then
        warn "Could not list the networks of addon $addon_name; networks it left behind stay."
        warn "  List them with: docker network ls --filter label=$label"
        return 0
    fi
    local -a kept=()
    local members member_name member_state member_project users
    while IFS=$'\t' read -r owner net; do
        # The listing is filtered by the label already; checking it again keeps a network of
        # another project out even if the filter was not applied.
        [ "$owner" = "$project" ] && [ -n "$net" ] || continue
        # Stopped containers too: Docker removes a network under them, and they would then
        # fail to start with "network not found".
        if ! members="$(docker ps -a --filter "network=$net" \
                --format "{{.Names}}"$'\t'"{{.State}}"$'\t'"{{.Label \"com.docker.compose.project\"}}")"; then
            kept+=("$net (its containers could not be listed: docker ps -a --filter network=$net)")
            continue
        fi
        users=""
        while IFS=$'\t' read -r member_name member_state member_project; do
            [ -n "$member_name" ] || continue
            # A stopped leftover of the add-on itself (a one-off `run`, for one) is detached
            # like a core container; a running one is named.
            if { [ -n "$core_project" ] && [ "$member_project" = "$core_project" ]; } \
                    || { [ "$member_project" = "$project" ] && [ "$member_state" != "running" ]; }; then
                if docker network disconnect "$net" "$member_name" >/dev/null; then
                    info "Detached $member_name from network $net."
                else
                    users="${users:+$users, }$member_name (docker network disconnect $net $member_name)"
                fi
            else
                users="${users:+$users, }$member_name"
            fi
        done < <(printf '%s\n' "$members" | tr -d '\r')
        if [ -n "$users" ]; then
            kept+=("$net (in use by $users)")
        elif docker network rm "$net" >/dev/null; then
            info "Removed network $net."
        else
            kept+=("$net (docker network rm $net failed)")
        fi
    done < <(printf '%s\n' "$listing" | tr -d '\r')
    if [ "${#kept[@]}" -gt 0 ]; then
        warn "Addon $addon_name is uninstalled, but not every network it created was removed:"
        local item
        for item in ${kept[@]+"${kept[@]}"}; do
            warn "  $item"
        done
        warn "Once nothing uses a network any more, 'docker network rm <network>' removes it;"
        warn "with PAPAIA_SUBNET_POOL set, 'start' refuses while it exists."
    fi
    return 0
}

# The proxy hosts and the realm clients of an uninstalled add-on go in the steps that own
# them (lib/uninstall_journal.py). Run here so they are gone at once while the stack runs;
# otherwise the next 'papaia-ctl start' removes them. $1 = addon name
_addon_uninstall_sync() {
    local addon_name="$1" step
    for step in npm-provision keycloak-role-sync; do
        if ! ( cmd_"${step//-/_}" --config-dir="$CONFIG_DIR" ); then
            warn "$step did not finish; the proxy hosts and realm clients of $addon_name are"
            warn "removed at the next 'papaia-ctl start' (or run 'papaia-ctl $step')."
        fi
    done
}

# `papaia-ctl addon members allow|revoke|list` (lib/people_members.py): the operator's
# confirmation that an add-on may list the persons who hold one of its roles (papaia-people).
# `allow` shows the account and what it receives, then asks; without a terminal the account
# that was shown is named with --approve=<account>. -y never allows.
cmd_addon_members() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" addon_name="" json=0 approve=""
    shift || true
    case "$action" in
        allow|revoke|list) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'addon members' subcommand: '${action:-<none>}'. Valid: allow, revoke, list."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            --approve=*) approve="${1#*=}" ;;
            -y|--yes)
                error "addon members $action takes no -y: a confirmation is explicit (--approve=<account>)."
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for addon members $action: $1"; exit 2 ;;
            *)
                if [ -n "$addon_name" ]; then
                    error "addon members $action takes one add-on name."; exit 2
                fi
                addon_name="$1"
                ;;
        esac
        shift
    done
    if [ "$json" -eq 1 ] && [ "$action" != "list" ]; then
        error "--json is an option of 'addon members list' only."; exit 2
    fi
    if [ -n "$approve" ] && [ "$action" != "allow" ]; then
        error "--approve is an option of 'addon members allow' only."; exit 2
    fi
    if [ "$action" = "list" ] && [ -n "$addon_name" ]; then
        error "addon members list takes no add-on name."; exit 2
    fi
    if [ "$action" != "list" ] && [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon members $action <name>"; exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$action" in
        list)
            if [ "$json" -eq 1 ]; then
                py_cli addon-members-list --json
            else
                py_cli addon-members-list
            fi
            ;;
        revoke)
            py_cli addon-members-revoke --name="$addon_name"
            ;;
        allow)
            py_cli addon-members-show --name="$addon_name" || exit 2
            if [ -z "$approve" ]; then
                if ! is_tty; then
                    error "Without a terminal, name the account shown above: --approve=<account>."
                    exit 2
                fi
                approve="$(py_cli addon-members-show --name="$addon_name" --account-only)" || exit 2
                if ! confirm "Let $addon_name list these persons?" "N"; then
                    warn "Nothing was confirmed."
                    exit 1
                fi
            fi
            py_cli addon-members-allow --name="$addon_name" --approve="$approve"
            ;;
    esac
}

# `papaia-ctl addon chat allow|revoke|list` (ADR 0029, lib/chat_optin.py): the operator's
# opt-in of an add-on outside the suite for the chat, through the core chat relay. `allow`
# shows the add-on, its audience, its tools and the data class cap, then asks; without a
# terminal the audience that was shown is named with --approve=<audience>. -y never
# allows: the opt-in grants an exchange right. A write opt-in, and every opt-in while
# four eyes are in effect, waits for a second host account running the same command.
cmd_addon_chat() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" addon_name="" json=0 approve=""
    shift || true
    case "$action" in
        allow|revoke|list) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'addon chat' subcommand: '${action:-<none>}'. Valid: allow, revoke, list."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            --approve=*) approve="${1#*=}" ;;
            -y|--yes)
                error "addon chat $action takes no -y: the opt-in is confirmed explicitly (--approve=<audience>)."
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for addon chat $action: $1"; exit 2 ;;
            *)
                if [ -n "$addon_name" ]; then
                    error "addon chat $action takes one add-on name."; exit 2
                fi
                addon_name="$1"
                ;;
        esac
        shift
    done
    if [ "$json" -eq 1 ] && [ "$action" != "list" ]; then
        error "--json is an option of 'addon chat list' only."; exit 2
    fi
    if [ -n "$approve" ] && [ "$action" != "allow" ]; then
        error "--approve is an option of 'addon chat allow' only."; exit 2
    fi
    if [ "$action" = "list" ] && [ -n "$addon_name" ]; then
        error "addon chat list takes no add-on name."; exit 2
    fi
    if [ "$action" != "list" ] && [ -z "$addon_name" ]; then
        error "Usage: papaia-ctl addon chat $action <name>"; exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$action" in
        list)
            if [ "$json" -eq 1 ]; then
                py_cli addon-chat-list --json
            else
                py_cli addon-chat-list
            fi
            ;;
        revoke)
            py_cli addon-chat-revoke --name="$addon_name"
            ;;
        allow)
            py_cli addon-chat-show --name="$addon_name" || exit 2
            if [ -z "$approve" ]; then
                if ! is_tty; then
                    error "Without a terminal, name the audience shown above: --approve=<audience>."
                    exit 2
                fi
                approve="$(py_cli addon-chat-show --name="$addon_name" --audience-only)" || exit 2
                if ! confirm "Allow $addon_name in the chat (audience $approve)?" "N"; then
                    warn "Nothing was allowed."
                    exit 1
                fi
            fi
            py_cli addon-chat-allow --name="$addon_name" --approve="$approve"
            ;;
    esac
}

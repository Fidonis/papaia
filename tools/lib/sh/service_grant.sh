# shellcheck shell=bash
# papaia-ctl — service grants: service-grant list | approve | revoke (lib/service_grants.py,
# ADR 0060). The operator's confirmation that a service account reaches an audience another
# module serves for services. `approve` shows what it decides with a hash; without a terminal
# the hash is named with --accept-grant and the command stops with exit 4 until it is.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

cmd_service_grant() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" json=0 account="" audience="" effects="" accept=""
    shift || true
    case "$action" in
        list|approve|revoke) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'service-grant' subcommand: '${action:-<none>}'. Valid: list, approve, revoke."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --account|--audience|--effects|--accept-grant)
                if [ $# -lt 2 ] || [[ "$2" == -* ]]; then
                    error "$1 needs a value."; exit 2
                fi
                set -- "$1=$2" "${@:3}"
                continue
                ;;
            --account=|--audience=|--effects=|--accept-grant=)
                error "${1%=} needs a value."; exit 2
                ;;
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            --account=*) account="${1#*=}" ;;
            --audience=*) audience="${1#*=}" ;;
            --effects=*) effects="${1#*=}" ;;
            --accept-grant=*) accept="${1#*=}" ;;
            -y|--yes)
                error "service-grant $action takes no -y: a grant is confirmed explicitly."
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for service-grant $action: $1"; exit 2 ;;
        esac
        shift
    done
    if [ "$json" -eq 1 ] && [ "$action" != "list" ]; then
        error "--json is an option of 'service-grant list' only."; exit 2
    fi
    if [ -n "$effects" ] && [ "$action" != "approve" ]; then
        error "--effects is an option of 'service-grant approve' only."; exit 2
    fi
    if [ -n "$accept" ] && [ "$action" != "approve" ]; then
        error "--accept-grant is an option of 'service-grant approve' only."; exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done "The configuration belongs to the host account that ran setup; a second host account runs 'sudo tools/papaia-ctl service-grant $action ...' (README, 'service-grant')."
    case "$action" in
        list)
            if [ "$json" -eq 1 ]; then
                py_cli service-grant-list --json
            else
                py_cli service-grant-list
            fi
            ;;
        approve|revoke)
            if [ -z "$account" ] || [ -z "$audience" ]; then
                error "service-grant $action needs --account=NAME and --audience=NAME."
                exit 2
            fi
            local -a extra=()
            [ -n "$effects" ] && extra+=(--effects="$effects")
            [ -n "$accept" ] && extra+=(--accept-grant="$accept")
            py_cli "service-grant-$action" --account="$account" --audience="$audience" \
                ${extra[@]+"${extra[@]}"}
            ;;
    esac
}

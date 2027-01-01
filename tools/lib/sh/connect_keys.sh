# shellcheck shell=bash
# papaia-ctl — the key service of the connection registry: connect-keys init|unseal|status|
# bootstrap|renew (lib/connect_keys.py, docs/connect-keys.md). Sourced by tools/papaia-ctl;
# not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

cmd_connect_keys() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR"
    shift || true
    case "$sub" in
        init|unseal|status|bootstrap|renew) ;;
        *) error "Unknown 'connect-keys' subcommand: '${sub:-<none>}'. Valid: init, unseal, status, bootstrap, renew."; exit 2 ;;
    esac
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$sub:$1" in
            *:--config-dir=*) config_dir="${1#*=}" ;;
            init:--shares=*|init:--threshold=*)
                if ! [[ "${1#*=}" =~ ^[0-9]{1,2}$ ]]; then
                    error "${1%%=*} takes a number"; exit 2
                fi
                flags+=("$1") ;;
            bootstrap:--token-only|bootstrap:--keep-root|bootstrap:--rotate-recovery|renew:--force) flags+=("$1") ;;
            *:-h|*:--help) usage; exit 0 ;;
            *) error "Unknown option for connect-keys $sub: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli "connect-keys-$sub" ${flags[@]+"${flags[@]}"}
}

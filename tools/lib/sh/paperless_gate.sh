# shellcheck shell=bash
# papaia-ctl — service accounts at the Paperless gate: paperless-gate list | approve | revoke
# (lib/paperless_gate_services.py). A first host account requests the admission of a service
# account with audience mcp-paperless, a second one approves it; read only.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

cmd_paperless_gate() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" json=0 account="" effects=""
    shift || true
    case "$action" in
        list|approve|revoke) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'paperless-gate' subcommand: '${action:-<none>}'. Valid: list, approve, revoke."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            --account=*) account="${1#*=}" ;;
            --effects=*) effects="${1#*=}" ;;
            -y|--yes)
                error "paperless-gate $action takes no -y: an admission is decided explicitly."
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for paperless-gate $action: $1"; exit 2 ;;
        esac
        shift
    done
    if [ "$json" -eq 1 ] && [ "$action" != "list" ]; then
        error "--json is an option of 'paperless-gate list' only."; exit 2
    fi
    if [ -n "$effects" ] && [ "$action" != "approve" ]; then
        error "--effects is an option of 'paperless-gate approve' only."; exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$action" in
        list)
            if [ "$json" -eq 1 ]; then
                py_cli paperless-gate-list --json
            else
                py_cli paperless-gate-list
            fi
            ;;
        approve|revoke)
            if [ -z "$account" ]; then
                error "paperless-gate $action needs --account=svc-<module>-<purpose>."
                exit 2
            fi
            if [ "$action" = "approve" ] && [ -n "$effects" ]; then
                py_cli paperless-gate-approve --account="$account" --effects="$effects"
            else
                py_cli "paperless-gate-$action" --account="$account"
            fi
            ;;
    esac
}

# shellcheck shell=bash
# papaia-ctl — overlay: overlay drift [--json].
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# How far the overlay files and the operator's Compose override files are from the standard
# (lib/overlay_drift.py, ADR 0039). `drift` only reports and changes nothing. Exit 0 done,
# 2 invalid.
cmd_overlay() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" json=0
    shift || true
    case "$action" in
        drift) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'overlay' subcommand: '${action:-<none>}'. Valid: drift."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) json=1 ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for overlay $action: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ "$json" -eq 1 ]; then
        py_cli overlay-drift --json
    else
        py_cli overlay-drift
    fi
}

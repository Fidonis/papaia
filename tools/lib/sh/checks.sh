# shellcheck shell=bash
# papaia-ctl — operator alerting: checks run | list | timer enable|disable|status.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# The checks the add-ons declare and the core's own (lib/checks.py): `run` runs what is
# due and mails ALERT_MAIL_TO through the mail relay, `list` shows them with their last
# result, `timer` keeps the systemd timer that calls `run` every five minutes
# (lib/checks_timer.py; enable and disable need root).
cmd_checks() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" json=0 no_mail=0 all=0
    shift || true
    case "$action" in
        run|list) ;;
        timer)
            case "${1:-}" in
                enable|disable|status) action="timer-$1"; shift ;;
                *) error "Unknown 'checks timer' subcommand: '${1:-<none>}'. Valid: enable, disable, status."; exit 2 ;;
            esac
            ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'checks' subcommand: '${action:-<none>}'. Valid: run, list, timer."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json)
                if [ "$action" = "timer-enable" ] || [ "$action" = "timer-disable" ]; then
                    error "--json is an option of 'checks run', 'checks list' and 'checks timer status'."
                    exit 2
                fi
                json=1
                ;;
            --no-mail|--all)
                if [ "$action" != "run" ]; then
                    error "$1 is an option of 'checks run' only."
                    exit 2
                fi
                [ "$1" = "--no-mail" ] && no_mail=1
                [ "$1" = "--all" ] && all=1
                ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for checks: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "checks are not available in a distributed installation yet."
        exit 2
    fi
    local -a args=(checks --action="$action")
    [ "$json" -eq 1 ] && args+=(--json)
    [ "$no_mail" -eq 1 ] && args+=(--no-mail)
    [ "$all" -eq 1 ] && args+=(--all)
    py_cli ${args[@]+"${args[@]}"}
}

# After setup and upgrade: with ALERT_MAIL_TO set and no timer running the checks, say how
# to start it. Never fails the command it ends.
_checks_timer_offer() {
    local mode
    mode="$(_topology_mode 2>/dev/null)" || return 0
    [ "$mode" = "distributed" ] && return 0
    py_cli checks --action=offer 2>/dev/null || true
}

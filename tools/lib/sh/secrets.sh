# shellcheck shell=bash
# papaia-ctl — stored secrets: secrets rotate <target>, events list, events rotate.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# Replaces one stored secret. Targets:
#   paperless-gate/proxy     the proxy's own secret for the Paperless gate, a file of
#                            the core (lib/paperless_gate.py); the gate reads it when
#                            the add-on starts again
#   connect/credentials      the key sealing the connection registry's stored
#                            credentials; the running registry seals every one of them
#                            again (lib/connect_profile.py)
cmd_secrets_rotate() {
    local config_dir="$DEFAULT_CONFIG_DIR" target=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for secrets rotate: $1"; exit 2 ;;
            *)
                if [ -n "$target" ]; then
                    error "secrets rotate takes one target, got '$target' and '$1'"
                    exit 2
                fi
                target="$1"
                ;;
        esac
        shift
    done
    if [ -z "$target" ]; then
        error "Usage: papaia-ctl secrets rotate paperless-gate/proxy|connect/credentials [--config-dir=PATH]"
        exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli secrets-rotate --target="$target"
}

# The event deliveries between add-ons and their signing secrets (lib/events.py), read
# only: provider entry, receiver, target and the age of the secret, never its value.
cmd_events_list() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) extra+=(--json) ;;
            --check) extra+=(--check) ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for events list: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli events-list ${extra[@]+"${extra[@]}"}
}

cmd_events_rotate() {
    local config_dir="$DEFAULT_CONFIG_DIR"
    local -a extra=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --entry=*|--consumer=*|--overlap-hours=*) extra+=("$1") ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for events rotate: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    py_cli events-rotate ${extra[@]+"${extra[@]}"}
}

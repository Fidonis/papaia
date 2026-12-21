# shellcheck shell=bash
# papaia-ctl — overlay: overlay drift [--json], overlay archive FILE [--redundant-only] [-y].
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# How far the overlay files and the operator's Compose override files are from the standard,
# and putting such a file aside (lib/overlay_drift.py, lib/overlay_archive.py, ADR 0039).
# `drift` only reports and changes nothing; `archive` moves a file, or writes it without
# the keys that do nothing, and keeps the original (never deletes). Exit 0 done, 2 invalid
# or not confirmed.
cmd_overlay() {
    local config_dir="$DEFAULT_CONFIG_DIR" action="${1:-}" json=0 redundant_only=0 yes=0
    local file=""
    shift || true
    case "$action" in
        drift|archive) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'overlay' subcommand: '${action:-<none>}'. Valid: drift, archive."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --json) [ "$action" = "drift" ] || { error "Unknown option for overlay $action: $1"; exit 2; }
                    json=1 ;;
            --redundant-only) [ "$action" = "archive" ] || { error "Unknown option for overlay $action: $1"; exit 2; }
                    redundant_only=1 ;;
            -y|--yes) [ "$action" = "archive" ] || { error "Unknown option for overlay $action: $1"; exit 2; }
                    yes=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) error "Unknown option for overlay $action: $1"; exit 2 ;;
            *)
                if [ "$action" != "archive" ] || [ -n "$file" ]; then
                    error "Unexpected argument for overlay $action: $1"; exit 2
                fi
                file="$1" ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    if [ "$action" = "archive" ]; then
        if [ -z "$file" ]; then
            error "overlay archive needs the file, as 'papaia-ctl overlay drift' names it."
            exit 2
        fi
        local -a flags=()
        [ "$redundant_only" -eq 1 ] && flags+=(--redundant-only)
        [ "$yes" -eq 1 ] && flags+=(--yes)
        py_cli overlay-archive "$file" ${flags[@]+"${flags[@]}"}
        return
    fi
    if [ "$json" -eq 1 ]; then
        py_cli overlay-drift --json
    else
        py_cli overlay-drift
    fi
}

# The baseline of the drift check moves to the standard of the release now installed: at the
# end of `setup` and of a completed upgrade (ADR 0039). Without it a changed standard cannot
# be told from a deliberate override; a failure only costs that, so it is a warning.
_overlay_baseline_write() {
    py_cli overlay-baseline >/dev/null ||
        warn "The baseline of the overlay drift check was not written (see above); the next upgrade cannot tell conflicting keys."
}

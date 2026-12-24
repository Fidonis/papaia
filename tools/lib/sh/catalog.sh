# shellcheck shell=bash
# papaia-ctl catalog add | confirm | refresh | detach | list: the attached add-on catalogs
# (lib/cli_catalog.py, ADR 0049). Sourced by tools/papaia-ctl.

cmd_catalog_attached() {
    local action="$1" config_dir="$DEFAULT_CONFIG_DIR"
    local -a args=()
    shift
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            -y|--yes)
                error "catalog $action takes no -y: names are confirmed explicitly (--accept=<hash>)."
                exit 2
                ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    # `list` only reads.
    [ "$action" = list ] || _complete_name_restore || exit 2
    py_cli "catalog-$action" ${args[@]+"${args[@]}"}
}

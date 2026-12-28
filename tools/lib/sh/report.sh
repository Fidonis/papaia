# shellcheck shell=bash
# papaia-ctl — report: the permission report and its recertification; breakglass: the
# emergency account (lib/access_report.py, lib/breakglass.py, docs/permission-report.md).
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# An option is named without its value in an error: a mistyped --token=... must not
# put the token into the terminal's scrollback or a log.
_report_unknown() {
    error "Unknown option for $1: ${2%%=*}"
    exit 2
}

# papaia-ctl report permissions --by=person|system [--format=json|csv] --token-file=PATH|-
# papaia-ctl report confirm --key=KEY --digest=SHA256 --token-file=PATH|-
cmd_report() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" by="" format="json" token_file=""
    local key="" digest=""
    shift || true
    case "$sub" in
        permissions|confirm) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'report' subcommand: '${sub:-<none>}'. Valid: permissions, confirm."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --token-file=*) token_file="${1#*=}" ;;
            --by=*) [ "$sub" = "permissions" ] || _report_unknown "report $sub" "$1"; by="${1#*=}" ;;
            --format=*) [ "$sub" = "permissions" ] || _report_unknown "report $sub" "$1"; format="${1#*=}" ;;
            --key=*) [ "$sub" = "confirm" ] || _report_unknown "report $sub" "$1"; key="${1#*=}" ;;
            --digest=*) [ "$sub" = "confirm" ] || _report_unknown "report $sub" "$1"; digest="${1#*=}" ;;
            -h|--help) usage; exit 0 ;;
            *) _report_unknown "report $sub" "$1" ;;
        esac
        shift
    done
    if [ -z "$token_file" ]; then
        error "report $sub needs --token-file=PATH (or - for stdin): a person token for the audience papaia-audit."
        exit 2
    fi
    if [ "$sub" = "permissions" ]; then
        case "$by" in
            person|system) ;;
            *) error "--by must be person or system"; exit 2 ;;
        esac
        case "$format" in
            json|csv) ;;
            *) error "--format must be json or csv"; exit 2 ;;
        esac
    elif [ -z "$key" ] || [ -z "$digest" ]; then
        error "report confirm needs --key=person:<sub>|system:<audience> and --digest=sha256:<hex>"
        exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "'report' is not available in a distributed installation yet."
        exit 2
    fi
    py_cli join-stack-network || true
    if [ "$sub" = "permissions" ]; then
        py_cli report-permissions --by "$by" --format "$format" --token-file "$token_file"
    else
        py_cli report-confirm --key "$key" --digest "$digest" --token-file "$token_file"
    fi
}

# papaia-ctl breakglass create --address=EMAIL | rotate | status
# On a pre-release core only, create and rotate take --test-password-file=FILE: the new
# password is also written to that new file (lib/breakglass.py). It is read from the command
# line only; the core refuses it on a release version before anything else happens.
cmd_breakglass() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" address="" test_file="" test_seen=0
    shift || true
    case "$sub" in
        create|rotate|status) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'breakglass' subcommand: '${sub:-<none>}'. Valid: create, rotate, status."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --address=*) [ "$sub" = "create" ] || _report_unknown "breakglass $sub" "$1"; address="${1#*=}" ;;
            --test-password-file=*)
                [ "$sub" != "status" ] || _report_unknown "breakglass $sub" "$1"
                test_seen=$((test_seen + 1))
                test_file="${1#*=}"
                ;;
            --test-password-file)
                error "--test-password-file needs the name of a new file: --test-password-file=FILE"
                exit 2
                ;;
            -h|--help) usage; exit 0 ;;
            *) _report_unknown "breakglass $sub" "$1" ;;
        esac
        shift
    done
    if [ "$sub" = "create" ] && [ -z "$address" ]; then
        error "breakglass create needs --address=EMAIL: the operator address the account carries."
        exit 2
    fi
    if [ "$test_seen" -gt 0 ] && { [ "$test_seen" -ne 1 ] || [ -z "$test_file" ]; }; then
        error "--test-password-file=FILE is given once, with the name of a new file."
        exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        error "'breakglass' is not available in a distributed installation yet."
        exit 2
    fi
    py_cli join-stack-network || true
    local -a args=(breakglass --action "$sub")
    [ -n "$address" ] && args+=(--address "$address")
    [ -n "$test_file" ] && args+=(--test-password-file "$test_file")
    py_cli ${args[@]+"${args[@]}"}
}

# papaia-ctl startgate open --unverified --reason=TEXT --requested-by=SUB --confirmed-by=SUB
# Opens the core start gate held closed by an unreachable backup target (docs/lifecycle.md).
# papaia-ctl startgate acknowledge --reason=TEXT --by=SUB
# Acknowledges the review of an override whose persons were locked afterwards.
# papaia-ctl startgate open --unreplayed [--checked=CODE --reason=TEXT --requested-by=SUB
# --confirmed-by=SUB] and startgate acknowledge --unreplayed --reason=TEXT --by=SUB: jobs
# of papaia-replay that cannot run in a distributed installation (lib/startgate_unreplayed.py).
# `papaia-ctl doctor startgate` shows the gate.
cmd_startgate() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" unverified="" reason="" requested="" confirmed="" by=""
    local unreplayed="" checked=""
    shift || true
    case "$sub" in
        open|acknowledge) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'startgate' subcommand: '${sub:-<none>}'. Valid: open, acknowledge ('papaia-ctl doctor startgate' shows the gate)."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$sub:$1" in
            *:--config-dir=*) config_dir="${1#*=}" ;;
            *:--reason=*) reason="${1#*=}" ;;
            open:--unverified) unverified=1 ;;
            open:--unreplayed|acknowledge:--unreplayed) unreplayed=1 ;;
            open:--checked=*) checked="${1#*=}" ;;
            open:--requested-by=*) requested="${1#*=}" ;;
            open:--confirmed-by=*) confirmed="${1#*=}" ;;
            acknowledge:--by=*) by="${1#*=}" ;;
            *:-h|*:--help) usage; exit 0 ;;
            *) _report_unknown "startgate $sub" "$1" ;;
        esac
        shift
    done
    local action=""
    if [ "$sub" = "open" ] && [ -n "$unreplayed" ]; then
        # Without any of the four flags the open jobs are listed; nothing is changed.
        if [ -z "$checked$reason$requested$confirmed" ] && [ -z "$unverified" ]; then
            action="list"
        elif [ -z "$unverified" ] && [ -n "$checked" ] && [ -n "$reason" ] \
            && [ -n "$requested" ] && [ -n "$confirmed" ]; then
            action="open"
        else
            error "startgate open --unreplayed takes --checked, --reason, --requested-by and --confirmed-by together, or none of them."
            exit 2
        fi
    elif [ "$sub" = "open" ]; then
        if [ -z "$unverified" ] || [ -z "$reason" ] || [ -z "$requested" ] || [ -z "$confirmed" ] || [ -n "$checked" ]; then
            error "startgate open needs --unverified, --reason, --requested-by and --confirmed-by."
            exit 2
        fi
    else
        if [ -z "$reason" ] || [ -z "$by" ]; then
            error "startgate acknowledge needs --reason and --by."
            exit 2
        fi
        [ -z "$unreplayed" ] || action="settle"
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ]; then
        if [ "$sub" = "open" ] && [ -z "$action" ]; then
            error "'startgate open --unverified' is not available in a distributed installation."
            exit 2
        fi
        [ -n "$action" ] || action="acknowledge"
    else
        py_cli join-stack-network || true
    fi
    if [ -n "$action" ]; then
        local code=0
        py_cli startgate-unreplayed --action "$action" --reason "$reason" \
            --requested-by "$requested" --confirmed-by "$confirmed" --checked "$checked" \
            --by "$by" || code=$?
        # The rows written on the node of papaia-lifecycle go to papaia-audit now.
        [ "$action" = "list" ] || py_cli audit-deliver --quiet || true
        return "$code"
    fi
    if [ "$sub" = "acknowledge" ]; then
        py_cli startgate-acknowledge --reason "$reason" --by "$by"
    else
        py_cli startgate-open --reason "$reason" --requested-by "$requested" --confirmed-by "$confirmed"
    fi
}

# papaia-ctl keycloak-console open|close|status: a short, recorded window in which the
# edge serves Keycloak's admin console (lib/idp_console.py, ADR 0038).
cmd_keycloak_console() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" minutes="" reason="" requested=""
    shift || true
    case "$sub" in
        open|close|status) ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown 'keycloak-console' subcommand: '${sub:-<none>}'. Valid: open, close, status."; exit 2 ;;
    esac
    while [ $# -gt 0 ]; do
        case "$sub:$1" in
            *:--config-dir=*) config_dir="${1#*=}" ;;
            open:--minutes=*) minutes="${1#*=}" ;;
            open:--reason=*) reason="${1#*=}" ;;
            open:--requested-by=*|close:--requested-by=*) requested="${1#*=}" ;;
            *:-h|*:--help) usage; exit 0 ;;
            *) _report_unknown "keycloak-console $sub" "$1" ;;
        esac
        shift
    done
    if [ "$sub" = "open" ] && { [ -z "$minutes" ] || [ -z "$reason" ]; }; then
        error "keycloak-console open needs --minutes and --reason."
        exit 2
    fi
    if [ -n "$minutes" ] && ! [[ "$minutes" =~ ^[0-9]{1,4}$ ]]; then
        error "--minutes: a whole number of minutes."
        exit 2
    fi
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    local mode
    mode="$(_topology_mode)" || exit 3
    if [ "$mode" = "distributed" ] && [ "$sub" != "status" ]; then
        error "'keycloak-console' is not available in a distributed installation yet."
        exit 2
    fi
    local args=(--action "$sub")
    [ -n "$minutes" ] && args+=(--minutes "$minutes")
    [ -n "$reason" ] && args+=(--reason "$reason")
    [ -n "$requested" ] && args+=(--requested-by "$requested")
    if [ "$sub" != "status" ]; then
        py_cli join-stack-network || true
    fi
    py_cli keycloak-console ${args[@]+"${args[@]}"}
}

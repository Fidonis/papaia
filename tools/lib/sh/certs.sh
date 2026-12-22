# shellcheck shell=bash
# papaia-ctl — local CA + Keycloak TLS certificate generation.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

_is_local_auth_host() {
    # Returns 0 when the URL's hostname is a local/non-FQDN host for which a
    # locally-generated CA certificate is appropriate: localhost,
    # host.docker.internal, 127.0.0.1, or any bare IPv4 address.
    # A real domain (e.g. auth.example.com) returns 1 -- the operator handles
    # TLS there via their own reverse proxy with a proper certificate.
    local url="$1"
    local host
    host="${url#*://}"   # strip scheme
    host="${host%%:*}"   # strip port
    host="${host%%/*}"   # strip path
    [ -z "$host" ] && return 0
    case "$host" in
        localhost|host.docker.internal|127.0.0.1) return 0 ;;
        [0-9]*.[0-9]*.[0-9]*.[0-9]*) return 0 ;;
    esac
    return 1
}

# Server certificates live at most 825 days and carry serverAuth: macOS, and the browsers
# that use its verifier, reject a TLS certificate without them even under a trusted CA.
_KEYCLOAK_CERT_DAYS=825
# A server certificate this close to its end (in seconds) is issued again.
_KEYCLOAK_CERT_RENEW_BEFORE=$((30 * 24 * 3600))
# The names Keycloak's certificate serves. A new local CA is limited to them (name
# constraints), so its key cannot issue a certificate for any other domain that a browser
# trusting the CA would accept. A CA made before keeps working without the limit.
_LOCAL_CA_DNS_NAMES="keycloak localhost host.docker.internal"

# Runs `openssl "$@"` for the step named in $1. Its output is kept back unless it fails:
# then the step and openssl's own message are printed and papaia-ctl exits.
_openssl_step() {
    local step="$1"; shift
    local output
    if ! output="$(openssl "$@" 2>&1)"; then
        error "Certificate generation failed: $step."
        if [ -n "$output" ]; then
            printf '%s\n' "$output" | sed 's/^/    openssl: /' >&2
        fi
        error "openssl: $(openssl version 2>/dev/null || echo unknown)"
        exit 2
    fi
}

# Returns 0 when the Keycloak certificate in $1 has to be issued again: it predates
# serverAuth, or it ends within _KEYCLOAK_CERT_RENEW_BEFORE.
_keycloak_cert_outdated() {
    local crt="$1" text=""
    # Captured first: under pipefail an early `grep -q` lets openssl die of SIGPIPE, and a
    # current certificate would be issued again. An unreadable one is still outdated.
    text="$(openssl x509 -in "$crt" -noout -text 2>/dev/null)" || return 0
    grep -q "TLS Web Server Authentication" <<< "$text" || return 0
    openssl x509 -in "$crt" -noout -checkend "$_KEYCLOAK_CERT_RENEW_BEFORE" >/dev/null 2>&1 \
        || return 0
    return 1
}

# Issues the Keycloak server certificate for the key in $keys_dir, signed by the local CA.
# The certificates are in $certs_dir, which many services mount; the keys and the
# intermediates of the signing step stay in $keys_dir, which only Keycloak's key leaves
# (lib/local_ca.py).
_issue_keycloak_cert() {
    local certs_dir="$1" keys_dir="$2"
    local ca_key="$keys_dir/local-ca.key" ca_crt="$certs_dir/local-ca.crt"
    local kc_key="$keys_dir/keycloak.key" kc_crt="$certs_dir/keycloak.crt"
    local csr="$keys_dir/keycloak.csr" ext="$keys_dir/keycloak-san.ext"
    local serial="$keys_dir/local-ca.srl"

    _openssl_step "Keycloak certificate request" req -new -key "$kc_key" -out "$csr" \
        -subj "/CN=keycloak/O=papAIa"

    # SAN covers all names the certificate must serve
    local san="" name
    for name in $_LOCAL_CA_DNS_NAMES; do san="${san:+$san,}DNS:$name"; done
    printf '%s\n' \
        "subjectAltName=$san" \
        "basicConstraints=critical,CA:FALSE" \
        "keyUsage=critical,digitalSignature,keyEncipherment" \
        "extendedKeyUsage=serverAuth" \
        > "$ext"

    # Written next to the old certificate first: a failed run leaves the old one in place.
    _openssl_step "Keycloak certificate signing" x509 -req -in "$csr" \
        -CA "$ca_crt" -CAkey "$ca_key" -CAserial "$serial" -CAcreateserial \
        -out "$kc_crt.new" -days "$_KEYCLOAK_CERT_DAYS" \
        -extfile "$ext"
    mv -f "$kc_crt.new" "$kc_crt"

    # The certificate is public; the key keeps the mode `start` gives it (lib/local_ca.py).
    chmod 644 "$kc_crt"

    # Remove ephemeral intermediates
    rm -f "$csr" "$ext" "$serial" "$certs_dir/local-ca.srl"
}

# A root run in the configuration directory of another account leaves keys/ and the keys in
# it with that account, as lib/local_ca.py does: the next run without sudo and papaia-manager
# set their modes as that account. A configuration directory root owns keeps them with root.
_keys_to_config_owner() {
    local keys_dir="$1" owner
    [ "$(id -u)" -eq 0 ] || return 0
    owner="$(ls -nd "$CONFIG_DIR" | awk '{print $3 ":" $4}')"
    case "$owner" in
        0:* | "") return 0 ;;
    esac
    chown "$owner" "$keys_dir"
    local key
    for key in "$keys_dir/local-ca.key" "$keys_dir/keycloak.key"; do
        [ -f "$key" ] && chown "$owner" "$key"
    done
    return 0
}

_ensure_keycloak_certs() {
    local certs_dir="$CONFIG_DIR/certs"
    local keys_dir="$CONFIG_DIR/keys"
    local ca_key="$keys_dir/local-ca.key"
    local ca_crt="$certs_dir/local-ca.crt"
    local kc_key="$keys_dir/keycloak.key"
    local kc_crt="$certs_dir/keycloak.crt"

    command -v openssl >/dev/null 2>&1 || {
        error "openssl not found. Required for Keycloak TLS certificate generation."
        exit 2
    }

    # certs/ is mounted into many services and holds certificates only; the keys live in
    # keys/ (0700). Releases up to 1.13 kept them in certs/: such a key is moved, and wins
    # over one in keys/, since it belongs to the certificates beside it (lib/local_ca.py
    # does the same on every render).
    mkdir -p "$certs_dir" "$keys_dir"
    chmod 700 "$keys_dir"
    local name
    for name in local-ca.key keycloak.key; do
        if [ -f "$certs_dir/$name" ]; then
            mv -f "$certs_dir/$name" "$keys_dir/$name"
            info "Moved certs/$name to keys/$name."
        fi
    done

    _keys_to_config_owner "$keys_dir"

    # The CA key is read by papaia-ctl only; no container mounts it. Not fatal: a file
    # someone else owns keeps its mode.
    [ -f "$ca_key" ] && { chmod 600 "$ca_key" 2>/dev/null || true; }

    if [ -f "$ca_key" ] && [ -f "$ca_crt" ] && [ -f "$kc_key" ] && [ -f "$kc_crt" ]; then
        if ! _keycloak_cert_outdated "$kc_crt"; then
            info "Keycloak TLS certificates already present — skipping generation."
            return 0
        fi
        # Same CA and key: a browser or keychain that trusts the CA keeps trusting it.
        info "Renewing the Keycloak TLS certificate (signed by the existing local CA)..."
        _issue_keycloak_cert "$certs_dir" "$keys_dir"
        success "Keycloak TLS certificate renewed in $certs_dir."
        warn "A running Keycloak keeps the old certificate until it restarts:" \
            "run 'papaia-ctl stop' and 'papaia-ctl start'."
        return 0
    fi

    info "Generating local CA and Keycloak TLS certificates..."

    # Local CA key + self-signed certificate, limited to Keycloak's names
    local constraints=""
    for name in $_LOCAL_CA_DNS_NAMES; do
        constraints="${constraints:+$constraints,}permitted;DNS:$name"
    done
    # Both keys are created under umask 077: neither is readable by others for a moment.
    local umask_before
    umask_before="$(umask)"
    umask 077
    _openssl_step "local CA key" genrsa -out "$ca_key" 4096
    _openssl_step "Keycloak key" genrsa -out "$kc_key" 4096
    umask "$umask_before"
    chmod 600 "$ca_key" "$kc_key"
    _keys_to_config_owner "$keys_dir"
    _openssl_step "local CA certificate" req -new -x509 -key "$ca_key" -out "$ca_crt" \
        -days 3650 \
        -subj "/CN=papaia-local-ca/O=papAIa" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "nameConstraints=critical,$constraints"

    # Keycloak's server certificate. Its key is 0600 here; `start` gives it the owner or
    # mode Keycloak's container user needs (lib/local_ca.py).
    _issue_keycloak_cert "$certs_dir" "$keys_dir"

    # The certificate is read by the containers that trust Keycloak; the key stays private.
    chmod 644 "$ca_crt"

    success "Keycloak TLS certificates generated in $certs_dir (keys in $keys_dir)."
}

# macOS only, for a local auth host: browsers there check Keycloak's certificate against
# the user's keychain, and they reach Keycloak under the auth host's name from the Mac
# itself, where host.docker.internal resolves only with an /etc/hosts entry. Offers to
# trust the local CA for TLS server certificates only (no admin rights needed) and names
# what is still missing. Reads AUTH_HOST from the rendered $CONFIG_DIR/.env, so a derived
# default counts too.
_macos_local_tls_steps() {
    local non_interactive="$1"
    [ "$(uname -s)" = "Darwin" ] || return 0
    local auth_host=""
    [ -f "$CONFIG_DIR/.env" ] && auth_host="$(sed -n 's/^AUTH_HOST=//p' "$CONFIG_DIR/.env" | tail -n 1)"
    [ -n "$auth_host" ] || return 0
    _is_local_auth_host "$auth_host" || return 0
    local ca_crt="$CONFIG_DIR/certs/local-ca.crt"
    local kc_crt="$CONFIG_DIR/certs/keycloak.crt"
    local keychain="$HOME/Library/Keychains/login.keychain-db"
    [ -f "$ca_crt" ] || return 0

    # Asked the way a browser asks: Keycloak's certificate under the TLS server policy. A
    # trust limited to that policy (-p ssl) does not show when the CA alone is checked.
    if ! security verify-cert -c "$kc_crt" -c "$ca_crt" -p ssl -L >/dev/null 2>&1; then
        if [ "$non_interactive" -eq 0 ] && is_tty \
            && confirm "Trust the local CA in your login keychain, so browsers on this Mac accept Keycloak?" "Y" \
            && security add-trusted-cert -r trustRoot -p ssl -k "$keychain" "$ca_crt"; then
            success "Local CA trusted for TLS in $keychain."
        else
            warn "Browsers on this Mac reject Keycloak until the local CA is trusted. Run:"
            printf '  security add-trusted-cert -r trustRoot -p ssl -k %s %s\n' "$keychain" "$ca_crt" >&2
        fi
    fi

    local host="${auth_host#*://}"
    host="${host%%:*}"
    host="${host%%/*}"
    if [ "$host" = "host.docker.internal" ] \
        && ! dscacheutil -q host -a name "$host" 2>/dev/null | grep '^ip_address:' >/dev/null; then
        warn "$host does not resolve on this Mac, so browsers cannot reach Keycloak. Run:"
        printf '  echo "127.0.0.1 %s" | sudo tee -a /etc/hosts\n' "$host" >&2
    fi
}

# macOS only, once the edge CA exists (ADR 0035): browsers on this Mac check the host names
# of the bundled proxy against the login keychain. Offers to trust the edge CA for TLS
# server certificates only, or prints the command, as for the local CA above. The edge CA
# is name-constrained to the installation's domains, so this trust covers no other name.
_macos_edge_tls_steps() {
    local non_interactive="$1"
    [ "$(uname -s)" = "Darwin" ] || return 0
    local ca_crt="$CONFIG_DIR/certs/edge-ca.crt"
    local keychain="$HOME/Library/Keychains/login.keychain-db"
    [ -f "$ca_crt" ] || return 0
    # The first leaf in glob order; no pipeline, so no reader stops one early. The leaves
    # live with the CA key in pki/edge/, which no container mounts.
    local leaf="" candidate
    for candidate in "$CONFIG_DIR"/pki/edge/leaves/*/tls.crt; do
        [ -f "$candidate" ] && { leaf="$candidate"; break; }
    done
    # Asked with a leaf under the TLS server policy, as a browser asks (see above).
    if [ -n "$leaf" ] && security verify-cert -c "$leaf" -c "$ca_crt" -p ssl -L >/dev/null 2>&1; then
        return 0
    fi
    if [ "$non_interactive" -eq 0 ] && is_tty \
        && confirm "Trust the edge CA in your login keychain, so browsers on this Mac accept the installation's host names?" "Y" \
        && security add-trusted-cert -r trustRoot -p ssl -k "$keychain" "$ca_crt"; then
        success "Edge CA trusted for TLS in $keychain."
    else
        warn "Browsers on this Mac reject the installation's host names until the edge CA is trusted. Run:"
        printf '  security add-trusted-cert -r trustRoot -p ssl -k %s %s\n' "$keychain" "$ca_crt" >&2
    fi
}

# Run as root, `pki renew` also hands the client folders of the audit sources to their
# services, as `start` as root does. Before the first `start` there is no ingest CA and
# nothing to hand over.
_pki_hand_over_audit() {
    [ "$(id -u)" -eq 0 ] || return 0
    [ -f "$CONFIG_DIR/infra/audit/pki/ca.crt" ] || return 0
    py_cli audit-source-certs
}

# papaia-ctl pki status|renew|rotate-ca|purge — the platform PKI (docs/pki.md). `start`
# issues and renews on its own; `renew` is for a daily timer, `--force` issues every leaf
# again; `rotate-ca` stages a new CA (made here, or one of the company PKI with
# --cert/--key/--chain) and, run again, makes it the active one; `purge` deletes the
# issued files (and with --ca the CA) while the stack is stopped. `renew` and `rotate-ca`
# restart a running me-web whose module CAs they changed (_me_web_reload_module_ca).
cmd_pki() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR" yes=0 ca=0
    shift || true
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$sub:$1" in
            *:--config-dir=*) config_dir="${1#*=}" ;;
            renew:--force) flags+=(--force) ;;
            rotate-ca:--cert=*) flags+=("--ca-cert=${1#*=}") ;;
            rotate-ca:--key=*) flags+=("--ca-key=${1#*=}") ;;
            rotate-ca:--chain=*) flags+=("--ca-chain=${1#*=}") ;;
            status:--json) flags+=(--json) ;;
            purge:--ca) flags+=(--ca); ca=1 ;;
            purge:-y|purge:--yes) yes=1 ;;
            *:-h|*:--help) usage; exit 0 ;;
            *) error "Unknown option for pki ${sub:-<none>}: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$sub" in
        status)    py_cli pki-status ${flags[@]+"${flags[@]}"} ;;
        renew)     py_cli pki-issue ${flags[@]+"${flags[@]}"}; _pki_hand_over_audit
                   _me_web_reload_module_ca ;;
        rotate-ca) py_cli pki-issue --rotate-ca ${flags[@]+"${flags[@]}"}; _me_web_reload_module_ca ;;
        purge)
            if [ "$yes" -ne 1 ]; then
                if ! is_tty; then
                    error "pki purge deletes the issued certificates; without a terminal it needs -y."
                    exit 2
                fi
                local what="the certificates the platform PKI issued"
                [ "$ca" -eq 1 ] && what="$what and its CA"
                confirm "Delete $what? The next start issues them again." "N" || exit 1
            fi
            py_cli pki-purge ${flags[@]+"${flags[@]}"} ;;
        *) error "Unknown 'pki' subcommand: '${sub:-<none>}'. Valid: status, renew, rotate-ca, purge."; exit 2 ;;
    esac
}

# papaia-ctl certs renew|status — the older names of `pki renew|status`; `--ca` is
# `pki rotate-ca`, one step of a new CA.
cmd_certs() {
    local sub="${1:-}" config_dir="$DEFAULT_CONFIG_DIR"
    shift || true
    local -a flags=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --force) [ "$sub" = "renew" ] && flags+=(--force) || { error "Unknown option for certs $sub: $1"; exit 2; } ;;
            --ca) [ "$sub" = "renew" ] && flags+=(--rotate-ca) || { error "Unknown option for certs $sub: $1"; exit 2; } ;;
            --json) [ "$sub" = "status" ] && flags+=(--json) || { error "Unknown option for certs $sub: $1"; exit 2; } ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for certs $sub: $1"; exit 2 ;;
        esac
        shift
    done
    # shellcheck disable=SC2034  # read by py_cli and _require_setup_done
    CONFIG_DIR="$config_dir"
    _require_setup_done
    case "$sub" in
        renew)  py_cli pki-issue ${flags[@]+"${flags[@]}"}; _pki_hand_over_audit
                _me_web_reload_module_ca ;;
        status) py_cli pki-status ${flags[@]+"${flags[@]}"} ;;
        *) error "Unknown 'certs' subcommand: '${sub:-<none>}'. Valid: renew, status."; exit 2 ;;
    esac
}

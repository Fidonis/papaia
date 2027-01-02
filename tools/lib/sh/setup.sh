# shellcheck shell=bash
# papaia-ctl — `setup` command: wizard, sticky defaults, py_cli handoff.
# Sourced by tools/papaia-ctl; not executable on its own.
# shellcheck disable=SC2154  # globals (colors, CONFIG_DIR, ...) come from the entrypoint

# The topology flags of the setup run in progress (see cmd_setup). Declared here so that
# _run_setup_py can be called on its own.
SETUP_TOPOLOGY_ARGS=()
# The LocalAI runtime flag of the setup run in progress, same lifetime.
SETUP_LOCALAI_ARGS=()
# The knowledge map switch of the setup run in progress, same lifetime.
SETUP_KNOWLEDGE_MAP_ARGS=()
# The memory switch of the setup run in progress, same lifetime.
SETUP_MEMORY_ARGS=()
SETUP_SANDBOX_ARGS=()
# The switch of the layout extractor of the RAG system, same lifetime.
SETUP_RAG_DOCLING_ARGS=()
# The Mein Bereich switch of the setup run in progress, same lifetime.
SETUP_ME_ARGS=()
# The connection registry switch of the setup run in progress, same lifetime.
SETUP_CONNECT_ARGS=()
# The key service of the registry (profile connect-keyservice), same lifetime.
SETUP_CONNECT_KEYSERVICE_ARGS=()
# --model-gateway and --enable-litellm, same lifetime.
SETUP_GATEWAY_ARGS=()
# The chat switch of the setup run in progress, same lifetime.
SETUP_LIBRECHAT_ARGS=()
# The record of the question round (lib/setup_answers.py), same lifetime.
SETUP_ANSWERS_ARGS=()
# The address range of the Docker networks (lib/subnet_pool.py), same lifetime.
SETUP_NETWORK_ARGS=()

# Reads a py_cli subcommand's KEY=VALUE output into the current shell's
# variables.
_load_kv() {
    local line key value
    while IFS= read -r line; do
        # Strip a trailing CR: on Windows the Python interpreter emits CRLF
        # line endings, which would otherwise leave every value ending in \r
        # (e.g. AUTH_PROVIDER=internal_keycloak\r fails validation downstream).
        line="${line%$'\r'}"
        [ -z "$line" ] && continue
        key="${line%%=*}"
        value="${line#*=}"
        printf -v "$key" '%s' "$value"
    done < <(py_cli "$@")
}

# Sticky/derived prompt defaults (APP_HOST_STICKY, AUTH_HOST_STICKY,
# AUTH_HOST_DERIVED, ...).
load_defaults() { _load_kv defaults; }

# LocalAI accelerator detection (LOCALAI_VARIANT_NVIDIA, ..._LABEL, ..._WARN,
# LOCALAI_VARIANT_RECOMMENDED). Loaded lazily: it forks nvidia-smi and docker,
# so it must not run on every setup invocation the way load_defaults does.
load_localai_variants() {
    # The GPU probe is a user-visible multi-second wait and its result cannot
    # change within one setup run, so one probe serves every caller (the
    # LocalAI prompt, the voice prompt, and both --*-variant=auto paths).
    # Callers in a $(...) subshell inherit the parent's cache but cannot fill
    # it — cmd_setup therefore probes in the parent before those prompts. The
    # message goes to stderr so a subshell's captured stdout stays clean.
    [[ -n "${LOCALAI_VARIANTS_LOADED:-}" ]] && return 0
    printf '  Detecting available GPU accelerators, this can take a few seconds ...\n' >&2
    _load_kv localai-variants
    LOCALAI_VARIANTS_LOADED=1
}

cmd_setup() {
    local orig_argc=$#
    # The switches of this call, by name: each one counts as an input (BE-03). The
    # answer file is the question round itself, not one more input.
    # The switches that set what the round decides (host names, proxy, LocalAI, backup
    # target, mail, memory) cannot stand beside it: the record and the configuration would part.
    local round_flags="" round_decided="" arg
    for arg in "$@"; do
        case "$arg" in
            --answers=*) ;;
            --app-host=*|--auth-host=*|--npm-admin-host=*|--librechat-host=*|--manager-host=*\
            |--litellm-host=*|--localai-host=*|--qdrant-host=*|--reverse-proxy-provider=*\
            |--local-ai|--no-local-ai|--memory|--no-memory|--backup-dir=*|--smtp|--no-smtp|--smtp-*)
                round_flags="${round_flags:+$round_flags,}${arg%%=*}"
                round_decided="${round_decided:+$round_decided, }${arg%%=*}" ;;
            -*) round_flags="${round_flags:+$round_flags,}${arg%%=*}" ;;
        esac
    done
    local answers_file="" round=0
    local config_dir="$DEFAULT_CONFIG_DIR" env_name="papaia"
    local host_ip="" app_host="" auth_host="" librechat_host="" litellm_host="" localai_host="" manager_host="" npm_admin_host=""
    local qdrant_host=""
    local auth_provider="" oidc_issuer=""
    local reverse_proxy_provider="" external_reverse_proxy="" allow_direct_port_access=0
    local web_search="" local_ai="" localai_variant="" localai_runtime="" manager="" rag="" voice="" voice_variant="" reranker_model="" backup_dir=""
    local knowledge_map="" memory="" me="" me_account_url="" connect="" librechat="" ca_bundle=""
    local model_gateway="" enable_litellm="" gateway_forwards_removed=""
    local smtp="" smtp_host="" smtp_port="" smtp_security="" smtp_user="" smtp_no_auth=0
    local smtp_from="" smtp_from_name="" smtp_password="${PAPAIA_SMTP_PASSWORD:-}"
    local force=0 non_interactive=0 env_only=0 approve_pairings=""
    # Extra `setup` arguments for the mail relay and the password for the Python side
    # (consumed by _run_setup_py). Reset on every run so a re-render never repeats them.
    SETUP_SMTP_ARGS=()
    SETUP_SMTP_PASSWORD=""
    # The topology of a distributed installation, same lifetime as the mail arguments.
    SETUP_TOPOLOGY_ARGS=()
    SETUP_LOCALAI_ARGS=()
    SETUP_KNOWLEDGE_MAP_ARGS=()
    SETUP_MEMORY_ARGS=()
    SETUP_SANDBOX_ARGS=()
    SETUP_RAG_DOCLING_ARGS=()
    SETUP_ME_ARGS=()
    SETUP_CONNECT_ARGS=()
    SETUP_CONNECT_KEYSERVICE_ARGS=()
    SETUP_GATEWAY_ARGS=()
    SETUP_LIBRECHAT_ARGS=()
    SETUP_ANSWERS_ARGS=()
    SETUP_NETWORK_ARGS=()

    while [ $# -gt 0 ]; do
        case "$1" in
            --config-dir=*) config_dir="${1#*=}" ;;
            --env=*) env_name="${1#*=}" ;;
            --host-ip=*) host_ip="${1#*=}" ;;
            --app-host=*) app_host="${1#*=}" ;;
            --auth-host=*) auth_host="${1#*=}" ;;
            --npm-admin-host=*) npm_admin_host="${1#*=}" ;;
            --librechat-host=*) librechat_host="${1#*=}" ;;
            --auth-provider=*)
                auth_provider="${1#*=}"
                case "$auth_provider" in
                    internal_keycloak|external_oidc) : ;;
                    *)
                        error "Invalid --auth-provider value: '$auth_provider' (must be 'internal_keycloak' or 'external_oidc')"
                        exit 2
                        ;;
                esac
                ;;
            --oidc-issuer=*) oidc_issuer="${1#*=}" ;;
            --reverse-proxy-provider=*)
                reverse_proxy_provider="${1#*=}"
                case "$reverse_proxy_provider" in
                    internal_nginx|external_proxy|no_proxy) : ;;
                    *)
                        error "Invalid --reverse-proxy-provider value: '$reverse_proxy_provider' (must be 'internal_nginx', 'external_proxy', or 'no_proxy')"
                        exit 2
                        ;;
                esac
                ;;
            --external-reverse-proxy) external_reverse_proxy="true" ;;
            --no-external-reverse-proxy) external_reverse_proxy="false" ;;
            --librechat) librechat="true" ;;
            --no-librechat) librechat="false" ;;
            --web-search) web_search="true" ;;
            --no-web-search) web_search="false" ;;
            --local-ai) local_ai="true" ;;
            --no-local-ai) local_ai="false" ;;
            --localai-host=*) localai_host="${1#*=}" ;;
            --localai-variant=*)
                localai_variant="${1#*=}"
                case "$localai_variant" in
                    cpu|nvidia-cuda-12|nvidia-cuda-13|intel|hipblas|vulkan|auto) : ;;
                    *)
                        error "Invalid --localai-variant value: '$localai_variant' (must be 'cpu', 'nvidia-cuda-12', 'nvidia-cuda-13', 'intel', 'hipblas', 'vulkan', or 'auto')"
                        exit 2
                        ;;
                esac
                ;;
            --localai-runtime=*)
                localai_runtime="${1#*=}"
                case "$localai_runtime" in
                    container|native) : ;;
                    *)
                        error "Invalid --localai-runtime value: '$localai_runtime' (must be 'container' or 'native')"
                        exit 2
                        ;;
                esac
                ;;
            --voice-variant=*)
                voice_variant="${1#*=}"
                case "$voice_variant" in
                    cpu|nvidia|hipblas|auto) : ;;
                    *)
                        error "Invalid --voice-variant value: '$voice_variant' (must be 'cpu', 'nvidia', 'hipblas', or 'auto')"
                        exit 2
                        ;;
                esac
                ;;
            --litellm-host=*) litellm_host="${1#*=}" ;;
            --model-gateway=*)
                model_gateway="${1#*=}"
                case "$model_gateway" in
                    agentgateway|litellm) : ;;
                    *)
                        error "Invalid --model-gateway value: '$model_gateway' (must be 'agentgateway' or 'litellm')"
                        exit 2
                        ;;
                esac
                ;;
            --enable-litellm=true|--enable-litellm=false) enable_litellm="${1#*=}" ;;
            --gateway-forwards-removed) gateway_forwards_removed=1 ;;
            --manager) manager="true" ;;
            --no-manager) manager="false" ;;
            --manager-host=*) manager_host="${1#*=}" ;;
            --rag) rag="true" ;;
            --no-rag) rag="false" ;;
            --rag-docling) SETUP_RAG_DOCLING_ARGS=(--enable-rag-docling=true) ;;
            --no-rag-docling) SETUP_RAG_DOCLING_ARGS=(--enable-rag-docling=false) ;;
            --qdrant-host=*) qdrant_host="${1#*=}" ;;
            --voice) voice="true" ;;
            --no-voice) voice="false" ;;
            --knowledge-map) knowledge_map="true" ;;
            --ca-bundle=*) ca_bundle="${1#*=}" ;;
            --no-knowledge-map) knowledge_map="false" ;;
            --memory) memory="true" ;;
            --no-memory) memory="false" ;;
            --sandbox) SETUP_SANDBOX_ARGS=(--enable-sandbox=true) ;;
            --no-sandbox) SETUP_SANDBOX_ARGS=(--enable-sandbox=false) ;;
            --me) me="true" ;;
            --no-me) me="false" ;;
            --me-account-url=*) me_account_url="${1#*=}" ;;
            --connect) connect="true" ;;
            --no-connect) connect="false" ;;
            --connect-key-service) SETUP_CONNECT_KEYSERVICE_ARGS=(--enable-connect-key-service=true) ;;
            --no-connect-key-service) SETUP_CONNECT_KEYSERVICE_ARGS=(--enable-connect-key-service=false) ;;
            --smtp) smtp="true" ;;
            --no-smtp) smtp="false" ;;
            --smtp-host=*) smtp_host="${1#*=}" ;;
            --smtp-port=*) smtp_port="${1#*=}" ;;
            --smtp-security=*)
                smtp_security="${1#*=}"
                case "$smtp_security" in
                    starttls|tls|none) : ;;
                    *)
                        error "Invalid --smtp-security value: '$smtp_security' (must be 'starttls', 'tls' or 'none')"
                        exit 2
                        ;;
                esac
                ;;
            --smtp-user=*) smtp_user="${1#*=}" ;;
            --smtp-no-auth) smtp_no_auth=1 ;;
            --smtp-from=*) smtp_from="${1#*=}" ;;
            --smtp-from-name=*) smtp_from_name="${1#*=}" ;;
            --reranker-model=*) reranker_model="${1#*=}" ;;
            --backup-dir=*) backup_dir="${1#*=}" ;;
            # Checked by the Python side before anything is written (lib/subnet_pool.py).
            --subnet-pool=*|--subnet-block=*|--no-subnet-pool) SETUP_NETWORK_ARGS+=("$1") ;;
            --allow-direct-port-access) allow_direct_port_access=1 ;;
            --force) force=1 ;;
            -y|--non-interactive) non_interactive=1 ;;
            --approve-pairings=*)
                # The one way to confirm the pairings without the question: the sha256 of
                # the list setup shows. -y never confirms them (security 1.4).
                approve_pairings="${1#*=}"
                if ! [[ "$approve_pairings" =~ ^(sha256:)?[0-9a-f]{64}$ ]]; then
                    error "Invalid --approve-pairings value: expected the sha256 of the pairing list (sha256:<64 hex digits>)"
                    exit 2
                fi
                ;;
            --env-only) env_only=1 ;;
            --answers=*)
                answers_file="${1#*=}"
                if [ -z "$answers_file" ] || [ ! -f "$answers_file" ]; then
                    error "--answers=FILE: no answer file at '$answers_file'"
                    exit 2
                fi
                ;;
            --topology=*)
                case "${1#*=}" in
                    single|distributed) SETUP_TOPOLOGY_ARGS+=("$1") ;;
                    *) error "Invalid --topology value: '${1#*=}' (must be 'single' or 'distributed')"; exit 2 ;;
                esac
                ;;
            --node=*|--place=*|--preset=*|--controller=*|--link-port=*|--topology-file=*)
                SETUP_TOPOLOGY_ARGS+=("$1") ;;
            -h|--help) usage; exit 0 ;;
            *) error "Unknown option for setup: $1"; exit 2 ;;
        esac
        shift
    done
    CONFIG_DIR="$config_dir"
    # A company CA bundle is checked before anything is written (docs/pki.md).
    if [ -n "$ca_bundle" ]; then
        _check_ca_bundle_flag "$ca_bundle" || exit 3
    fi

    # A distributed installation that is being upgraded, or whose nodes run another release
    # than this checkout, is re-rendered by `upgrade` only.
    if [ -f "$CONFIG_DIR/deployment.yaml" ] && grep -q '^topology:' "$CONFIG_DIR/deployment.yaml" \
        && [ "$(_topology_mode)" = "distributed" ]; then
        _cluster_require_unlocked
    fi

    load_defaults

    # The native runtime exists on an Apple Silicon Mac with Docker Desktop only. The way
    # back, --localai-runtime=container, is accepted everywhere: a configuration restored
    # on another host, or a Mac whose Docker Desktop is not running, must be able to leave
    # `native` without editing the root .env.
    local native_why_not=""
    if [ "$localai_runtime" = "native" ] || [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ]; then
        native_why_not="$(_native_localai_why_not)"
    fi
    if [ "$localai_runtime" = "native" ] && [ -n "$native_why_not" ]; then
        error "--localai-runtime=native needs an Apple Silicon Mac with Docker Desktop: $native_why_not."
        exit 2
    fi
    # Without a terminal there is nobody to ask, and setup -y changes nothing unasked; the
    # interactive setup below asks, or switches back to the container where native can never run.
    if [ -z "$localai_runtime" ] && [ -n "$native_why_not" ] && [ "${local_ai:-${LOCAL_AI_STICKY:-}}" = "true" ] \
        && { [ "$non_interactive" -eq 1 ] || [ "$env_only" -eq 1 ] || ! is_tty; }; then
        warn "LOCALAI_RUNTIME=native is stored, but $native_why_not; nothing starts LocalAI on this host."
        warn "  'papaia-ctl setup --localai-runtime=container' runs LocalAI in its container again."
    fi

    # Resolved here rather than in Python so the CLI contract downstream only
    # ever carries a concrete variant, and so the probe stays opt-in.
    if [ "$localai_variant" = "auto" ]; then
        load_localai_variants
        localai_variant="${LOCALAI_VARIANT_RECOMMENDED:-cpu}"
        info "Detected LocalAI image variant: $localai_variant"
    fi
    if [ "$voice_variant" = "auto" ]; then
        # The probe is pointless on a host that will not run the TTS engine:
        # resolve `auto` only when voice is (or stays) enabled, and let an
        # interactive enable fall through to the variant prompt instead.
        local voice_effective="${voice:-${VOICE_STICKY:-false}}"
        if [ "$voice_effective" = "true" ]; then
            load_localai_variants
            voice_variant="${VOICE_VARIANT_RECOMMENDED:-cpu}"
            [ -n "${VOICE_VARIANT_NVIDIA_WARN:-}" ] && warn "$VOICE_VARIANT_NVIDIA_WARN"
            info "Detected voice TTS image variant: $voice_variant"
        else
            voice_variant=""
        fi
    fi

    if [ "$env_only" -eq 1 ]; then
        info "Reusing existing configuration; re-rendering env files only."
        # Checked rather than left to `set -e`: `upgrade` calls this in a
        # condition context, where set -e is suppressed and an unchecked
        # failure would report "setup complete" over a broken render.
        if ! _run_setup_py "$env_name" "" "" "" "" "$host_ip" 0 "" "" "" "" "" "" "" "" "" "" "" "" "$backup_dir" "" "" ""; then
            error "setup failed."
            return 3
        fi
        if [ "${AUTH_PROVIDER_STICKY:-internal_keycloak}" = "internal_keycloak" ]; then
            _ensure_keycloak_certs
            _macos_local_tls_steps "$non_interactive"
        fi
        success "setup complete (re-render only)."
        return 0
    fi

    # The question round of a fresh installation (README, "Question round"): from the
    # answer file, or asked on the terminal. A distributed installation is described by
    # its switches instead.
    if [ -n "$answers_file" ]; then
        if _installation_exists; then
            error "--answers is for a fresh installation; $CONFIG_DIR holds one already."
            error "  Change it with the switches of 'papaia-ctl setup' instead."
            exit 2
        fi
        if [ -n "$round_decided" ]; then
            error "--answers decides what $round_decided would set (README, \"Question round\")."
            error "  Leave the switch out and answer in the file. Nothing was changed."
            exit 2
        fi
        round=1
    elif [ "$non_interactive" -eq 0 ] && is_tty && ! _installation_exists \
        && [ "${#SETUP_TOPOLOGY_ARGS[@]}" -eq 0 ]; then
        if [ -n "$round_decided" ]; then
            info "The switches $round_decided describe this installation; no question round."
        else
            round=1
        fi
    fi
    if [ "$round" -eq 1 ]; then
        local round_interactive=0
        [ "$non_interactive" -eq 0 ] && is_tty && round_interactive=1
        local round_rc=0
        _setup_round "$answers_file" "$round_interactive" "$round_flags" || round_rc=$?
        [ "$round_rc" -eq 0 ] || return "$round_rc"
        app_host="${app_host:-$ROUND_APP_HOST}"
        reverse_proxy_provider="${reverse_proxy_provider:-internal_nginx}"
        local_ai="${local_ai:-$ROUND_LOCAL_AI}"
        backup_dir="${backup_dir:-$ROUND_BACKUP_DIR}"
        approve_pairings="${approve_pairings:-$ROUND_APPROVE_PAIRINGS}"
        if [ "$ROUND_TLS" != "internal" ]; then
            info "Certificate bundle $ROUND_TLS checked; it is recorded in setup-answers.yaml."
            info "  The bundled proxy serves it once it is added as its custom certificate."
        fi
        # Answered: nothing below asks again.
        non_interactive=1
    fi

    # Bare re-run: zero args, interactive TTY, already seeded -> offer to
    # reuse everything as-is (just refresh the render) instead of
    # re-prompting for values that were already resolved on a prior run.
    if [ "$orig_argc" -eq 0 ] && [ "$CONFIG_SEEDED" = "true" ] && is_tty && [ "$non_interactive" -eq 0 ]; then
        info "Existing setup detected in $CONFIG_DIR"
        # Yes when the stored configuration cannot run here as it is.
        local reconfigure_default="N"
        info "  Server URL        = $APP_HOST_STICKY"
        if [ "${AUTH_PROVIDER_STICKY:-internal_keycloak}" = "external_oidc" ]; then
            info "  Identity provider = external OIDC"
        else
            info "  Keycloak URL      = ${AUTH_HOST_STICKY:-$AUTH_HOST_DERIVED}"
        fi
        if [ -n "${REVERSE_PROXY_PROVIDER_STICKY:-}" ]; then
            local _rp_label="Nginx Proxy Manager (bundled)"
            [ "$REVERSE_PROXY_PROVIDER_STICKY" = "external_proxy" ] && _rp_label="external proxy"
            [ "$REVERSE_PROXY_PROVIDER_STICKY" = "no_proxy" ] && _rp_label="no proxy (direct port access)"
            info "  Reverse proxy     = $_rp_label"
            [ "$REVERSE_PROXY_PROVIDER_STICKY" = "internal_nginx" ] && [ -n "${NPM_ADMIN_HOST_STICKY:-}" ] && \
                info "  NPM admin URL     = $NPM_ADMIN_HOST_STICKY"
        fi
        if [ -n "${LIBRECHAT_STICKY:-}" ]; then
            local _chat_label="disabled"
            [ "$LIBRECHAT_STICKY" = "true" ] && _chat_label="enabled"
            info "  LibreChat         = $_chat_label"
        fi
        [ "${LIBRECHAT_STICKY:-true}" = "true" ] && [ -n "${LIBRECHAT_HOST_STICKY:-}" ] && \
            info "  LibreChat URL     = $LIBRECHAT_HOST_STICKY"
        if [ -n "${WEB_SEARCH_STICKY:-}" ]; then
            local _ws_label="disabled"
            [ "$WEB_SEARCH_STICKY" = "true" ] && _ws_label="enabled"
            info "  Web Search        = $_ws_label"
            [ "$WEB_SEARCH_STICKY" = "true" ] && [ -n "${RERANKER_MODEL_STICKY:-}" ] && \
                info "  Reranker Model    = $RERANKER_MODEL_STICKY"
        fi
        if [ -n "${LOCAL_AI_STICKY:-}" ]; then
            local _lai_label="disabled"
            [ "$LOCAL_AI_STICKY" = "true" ] && _lai_label="enabled"
            info "  Local AI          = $_lai_label"
            [ "$LOCAL_AI_STICKY" = "true" ] && [ -n "${LOCALAI_HOST_STICKY:-}" ] && \
                info "  LocalAI URL       = $LOCALAI_HOST_STICKY"
            if [ "$LOCAL_AI_STICKY" = "true" ] && [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ] \
                && [ -n "$native_why_not" ]; then
                warn "  LocalAI runtime   = native (Apple GPU), not available here: $native_why_not"
                # A Docker that does not answer is no reason to leave native.
                [ "$native_why_not" != "$_NATIVE_DOCKER_SILENT" ] && reconfigure_default="Y"
            elif [ "$LOCAL_AI_STICKY" = "true" ] && [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ]; then
                info "  LocalAI runtime   = native (Apple GPU)"
            elif [ "$LOCAL_AI_STICKY" = "true" ] && [ -n "${LOCALAI_VARIANT_STICKY:-}" ]; then
                info "  LocalAI Image     = $LOCALAI_VARIANT_STICKY"
            fi
        fi
        if [ -n "${MANAGER_STICKY:-}" ]; then
            local _mgr_label="disabled"
            [ "$MANAGER_STICKY" = "true" ] && _mgr_label="enabled"
            info "  Extension Manager = $_mgr_label"
            [ "$MANAGER_STICKY" = "true" ] && [ -n "${MANAGER_HOST_STICKY:-}" ] && \
                info "  Manager URL       = $MANAGER_HOST_STICKY"
        fi
        if [ -n "${RAG_STICKY:-}" ]; then
            local _rag_label="disabled"
            [ "$RAG_STICKY" = "true" ] && _rag_label="enabled"
            info "  RAG System        = $_rag_label"
            [ "$RAG_STICKY" = "true" ] && [ -n "${QDRANT_HOST_STICKY:-}" ] && \
                info "  Qdrant URL        = $QDRANT_HOST_STICKY"
        fi
        if [ -n "${VOICE_STICKY:-}" ]; then
            local _voice_label="disabled"
            [ "$VOICE_STICKY" = "true" ] && _voice_label="enabled"
            info "  Voice (STT/TTS)   = $_voice_label"
            [ "$VOICE_STICKY" = "true" ] && [ -n "${VOICE_VARIANT_STICKY:-}" ] && \
                info "  Voice TTS Image   = $VOICE_VARIANT_STICKY"
        fi
        if [ -n "${KNOWLEDGE_MAP_STICKY:-}" ]; then
            local _km_label="disabled"
            [ "$KNOWLEDGE_MAP_STICKY" = "true" ] && _km_label="enabled"
            info "  Knowledge map     = $_km_label"
        fi
        info "  Mein Bereich      = enabled (mandatory)"
        info "  Workplace         = enabled (mandatory)"
        if [ -n "${CONNECT_STICKY:-}" ]; then
            local _connect_label="disabled"
            [ "$CONNECT_STICKY" = "true" ] && _connect_label="enabled"
            info "  Connect           = $_connect_label"
        fi
        if [ -n "${SMTP_STICKY:-}" ]; then
            local _smtp_label="disabled"
            [ "$SMTP_STICKY" = "true" ] && _smtp_label="enabled"
            info "  Mail relay        = $_smtp_label"
            [ "$SMTP_STICKY" = "true" ] && [ -n "${SMTP_HOST_STICKY:-}" ] && \
                info "  Mail server       = $SMTP_HOST_STICKY (sender ${SMTP_FROM_STICKY:-unset})"
        fi
        if ! confirm "Reconfigure?" "$reconfigure_default"; then
            info "Reusing existing configuration; re-rendering only."
            if ! _run_setup_py "$env_name" "" "" "" "" "$host_ip" 0 "" "" "" "" "" "" "" "" "" "" "" "" "$backup_dir" "" "" ""; then
                error "setup failed."
                return 3
            fi
            if [ "${AUTH_PROVIDER_STICKY:-internal_keycloak}" = "internal_keycloak" ]; then
                _ensure_keycloak_certs
                _macos_local_tls_steps "$non_interactive"
            fi
            if declare -F _overlay_baseline_write >/dev/null; then _overlay_baseline_write; fi
            success "setup complete (re-render only)."
            return 0
        fi
    fi

    if [ "$non_interactive" -eq 0 ] && is_tty; then
        info "papAIa setup — press Enter to keep each [default]."
        # One machine or several: asked of a new installation only. An installation that
        # completed a setup keeps its shape, so a re-run asks nothing new.
        if [ "${#SETUP_TOPOLOGY_ARGS[@]}" -eq 0 ] && ! _installation_exists; then
            _prompt_topology
        fi
        if [ -z "$app_host" ]; then
            app_host="$(prompt_field "Public URL of this server" \
                "Where browsers reach papAIa (scheme + host, no path)." \
                "PAPAIA_HOST" "${APP_HOST_STICKY:-http://host.docker.internal}")"
        fi
        if [ -z "$auth_provider" ]; then
            local provider_default="1"
            [ "${AUTH_PROVIDER_STICKY:-}" = "external_oidc" ] && provider_default="2"
            printf '\n%sIdentity provider%s\n' "$CYAN" "$NC" >&2
            printf '  1) Bundled Keycloak  — papAIa runs its own login (default)\n' >&2
            printf '  2) External OIDC     — use your existing provider\n' >&2
            local provider_choice
            provider_choice="$(prompt_with_default "  Choose" "$provider_default")"
            case "$provider_choice" in
                1|internal|internal_keycloak) auth_provider="internal_keycloak" ;;
                2|external|external_oidc) auth_provider="external_oidc" ;;
                *)
                    warn "Unrecognized choice '$provider_choice'; defaulting to bundled Keycloak."
                    auth_provider="internal_keycloak"
                    ;;
            esac
        fi
        if [ "$auth_provider" = "external_oidc" ] && [ "${AUTH_PROVIDER_STICKY:-}" != "external_oidc" ]; then
            if [ -z "$oidc_issuer" ]; then
                oidc_issuer="$(prompt_field "External OIDC provider" \
                    "Issuer URL of your provider. See src/infra/keycloak/README.md 'Switching to an External OIDC Provider'." \
                    "OIDC_ISSUER" "")"
            fi
        fi
        if [ -z "$auth_host" ] && [ "$auth_provider" != "external_oidc" ]; then
            # Empty when setup would derive it again (provider switch, or just the stored
            # app host's derivation); the stored app host's derivation comes from defaults.
            local auth_default="${AUTH_HOST_STICKY:-}"
            if [ -z "$auth_default" ] && [ "$app_host" = "${APP_HOST_STICKY:-}" ]; then
                auth_default="${AUTH_HOST_DERIVED:-}"
            fi
            [ -z "$auth_default" ] && auth_default="$(_derive_auth_default "$app_host")"
            auth_host="$(prompt_field "Public Keycloak URL" \
                "Where browsers reach the bundled Keycloak." \
                "AUTH_HOST" "$auth_default")"
        fi
        if [ -z "$reverse_proxy_provider" ]; then
            local rp_default="1"
            [ "${REVERSE_PROXY_PROVIDER_STICKY:-}" = "external_proxy" ] && rp_default="2"
            [ "${REVERSE_PROXY_PROVIDER_STICKY:-}" = "no_proxy" ] && rp_default="3"
            printf '\n%sReverse Proxy%s\n' "$CYAN" "$NC" >&2
            printf '  1) Bundled Nginx Proxy Manager  — papAIa ships its own reverse proxy (default)\n' >&2
            printf '  2) External proxy               — use your existing Traefik, Caddy, load balancer, ...\n' >&2
            printf '  3) No proxy                     — direct port access (development / air-gapped setups)\n' >&2
            local rp_choice
            rp_choice="$(prompt_with_default "  Choose" "$rp_default")"
            case "$rp_choice" in
                1|internal|internal_nginx) reverse_proxy_provider="internal_nginx" ;;
                2|external|external_proxy) reverse_proxy_provider="external_proxy" ;;
                3|none|no_proxy) reverse_proxy_provider="no_proxy" ;;
                *)
                    warn "Unrecognized choice '$rp_choice'; defaulting to bundled Nginx Proxy Manager."
                    reverse_proxy_provider="internal_nginx"
                    ;;
            esac
        fi
        if [ "$reverse_proxy_provider" = "internal_nginx" ] && [ -z "$npm_admin_host" ]; then
            local npm_admin_default="${NPM_ADMIN_HOST_STICKY:-}"
            [ -z "$npm_admin_default" ] && npm_admin_default="$(_derive_edge_default npm "$app_host")"
            [ -z "$npm_admin_default" ] && npm_admin_default="${NPM_ADMIN_HOST_DERIVED:-}"
            npm_admin_host="$(prompt_field "Public URL of NPM admin UI" \
                "Where browsers reach the Nginx Proxy Manager admin interface." \
                "NPM_ADMIN_HOST" "$npm_admin_default")"
        fi
        if [ -z "$librechat" ]; then
            # On by default, for a first setup and an upgrade alike; a previous opt-out
            # stays the default on a re-run.
            local chat_default="1"
            [ "${LIBRECHAT_STICKY:-}" = "false" ] && chat_default="2"
            printf '\n%sInstall the chat (LibreChat)%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — the chat interface with its history and tool servers (default)\n' >&2
            printf '  2) No   — skip the chat\n' >&2
            local chat_choice
            chat_choice="$(prompt_with_default "  Choose" "$chat_default")"
            case "$chat_choice" in
                1|[Yy]|[Yy]es|YES) librechat="true" ;;
                2|[Nn]|[Nn]o|NO)   librechat="false" ;;
                *)
                    warn "Unrecognized choice '$chat_choice'; defaulting to enabled."
                    librechat="true"
                    ;;
            esac
        fi
        # LibreChat is served for either auth provider, so ask in both cases.
        if [ "$librechat" = "true" ] && [ -z "$librechat_host" ]; then
            local librechat_default="${LIBRECHAT_HOST_STICKY:-}"
            [ -z "$librechat_default" ] && librechat_default="$(_derive_librechat_default "$app_host")"
            librechat_host="$(prompt_field "Public URL of LibreChat" \
                "Where browsers reach the chat UI." \
                "DOMAIN_SERVER" "$librechat_default")"
        fi
        # Asked where LiteLLM runs after this setup; a first one leaves it off.
        local litellm_runs="${LITELLM_STICKY:-false}"
        [ "$model_gateway" = "litellm" ] && litellm_runs=true
        [ "${#SETUP_TOPOLOGY_ARGS[@]}" -gt 0 ] && litellm_runs=true
        [ -n "$enable_litellm" ] && litellm_runs="$enable_litellm"
        if [ -z "$litellm_host" ] && [ "$litellm_runs" = "true" ]; then
            local litellm_default="${LITELLM_HOST_STICKY:-}"
            [ -z "$litellm_default" ] && litellm_default="$(_derive_litellm_default "$app_host")"
            litellm_host="$(prompt_field "Public URL of LiteLLM Proxy" \
                "Where browsers and services reach the LiteLLM proxy." \
                "LITELLM_PUBLIC_URL" "$litellm_default")"
        fi
        # Web search serves the chat and the workplace.
        if [ -z "$web_search" ]; then
            local web_search_default="1"
            [ "${WEB_SEARCH_STICKY:-}" = "false" ] && web_search_default="2"
            printf '\n%sEnable Web Search%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — activate SearXNG (meta-search) + Firecrawl (web crawler)\n' >&2
            printf '  2) No   — skip web search components\n' >&2
            local web_search_choice
            web_search_choice="$(prompt_with_default "  Choose" "$web_search_default")"
            case "$web_search_choice" in
                1|yes) web_search="true" ;;
                2|no)  web_search="false" ;;
                *)
                    warn "Unrecognized choice '$web_search_choice'; defaulting to enabled."
                    web_search="true"
                    ;;
            esac
        fi
        # Only the chat reranks results.
        if [ "$web_search" = "true" ] && [ "$librechat" = "true" ] && [ -z "$reranker_model" ]; then
            reranker_model="$(prompt_field "Reranker Model (optional)" \
                "LiteLLM model name for reranking (e.g. rerank/jina-reranker-v2-base-multilingual). Press Enter to skip — set RERANKER_MODEL manually later." \
                "RERANKER_MODEL" "${RERANKER_MODEL_STICKY:-}")"
        fi
        if [ -z "$local_ai" ]; then
            local local_ai_default="1"
            [ "${LOCAL_AI_STICKY:-}" = "false" ] && local_ai_default="2"
            printf '\n%sEnable Local AI%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — run local LLM inference via LocalAI (default)\n' >&2
            printf '  2) No   — skip LocalAI\n' >&2
            local local_ai_choice
            local_ai_choice="$(prompt_with_default "  Choose" "$local_ai_default")"
            case "$local_ai_choice" in
                1|yes) local_ai="true" ;;
                2|no)  local_ai="false" ;;
                *)
                    warn "Unrecognized choice '$local_ai_choice'; defaulting to disabled."
                    local_ai="false"
                    ;;
            esac
        fi
        # Asked before the URL: the native process has a fixed one and no image variant.
        # Where native can never run (no Apple Silicon Mac, another engine) a stored `native`
        # is not kept silently: nothing would start LocalAI. A Docker that does not answer
        # only asks, with native as the default.
        if [ "$local_ai" = "true" ] && [ -z "$localai_runtime" ]; then
            if [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ] \
                && [ "$native_why_not" = "$_NATIVE_DOCKER_SILENT" ]; then
                _localai_native_docker_silent
                localai_runtime="$(_prompt_localai_runtime)"
            elif [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ] && [ -n "$native_why_not" ]; then
                _localai_native_left_behind "$native_why_not"
                localai_runtime="container"
            elif [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ] || _native_localai_host; then
                localai_runtime="$(_prompt_localai_runtime)"
            fi
        fi
        local effective_runtime="${localai_runtime:-${LOCALAI_RUNTIME_STICKY:-container}}"
        if [ "$local_ai" = "true" ] && [ -z "$localai_host" ] && [ "$effective_runtime" != "native" ]; then
            local localai_default="${LOCALAI_HOST_STICKY:-}"
            # The stored URL of the native process (localhost) is no URL for the container.
            [ "${LOCALAI_RUNTIME_STICKY:-}" = "native" ] && localai_default=""
            [ -z "$localai_default" ] && localai_default="$(_derive_localai_default "$app_host")"
            localai_host="$(prompt_field "Public URL of LocalAI" \
                "Where browsers and LiteLLM reach LocalAI." \
                "LOCALAI_PUBLIC_URL" "$localai_default")"
        fi
        if [ "$local_ai" = "true" ] && [ -z "$localai_variant" ] && [ "$effective_runtime" != "native" ]; then
            # Probed in the parent shell: the prompt's $(...) subshell inherits
            # the result, and a later voice prompt reuses it instead of probing
            # again (the cache flag cannot escape a subshell).
            load_localai_variants
            localai_variant="$(_prompt_localai_variant)"
        fi
        if [ -z "$manager" ]; then
            manager="$(_prompt_manager)"
        fi
        if [ "$manager" = "true" ] && [ -z "$manager_host" ]; then
            local manager_default_url="${MANAGER_HOST_STICKY:-}"
            [ -z "$manager_default_url" ] && manager_default_url="$(_derive_manager_default "$app_host")"
            manager_host="$(prompt_field "Public URL of papaia-manager" \
                "Where browsers reach the extension management UI." \
                "MANAGER_PUBLIC_URL" "$manager_default_url")"
        fi
        if [ -z "$rag" ]; then
            # On for a fresh install, like the other profile questions; a previous
            # opt-out stays the default so a re-run does not flip it.
            local rag_default="1"
            [ "${RAG_STICKY:-}" = "false" ] && rag_default="2"
            printf '\n%sInstall RAG System%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — install Qdrant (vector database), its MCP server and the ingest service (default)\n' >&2
            printf '  2) No   — skip the RAG system\n' >&2
            local rag_choice
            rag_choice="$(prompt_with_default "  Choose" "$rag_default")"
            case "$rag_choice" in
                1|yes) rag="true" ;;
                2|no)  rag="false" ;;
                *)
                    warn "Unrecognized choice '$rag_choice'; defaulting to disabled."
                    rag="false"
                    ;;
            esac
        fi
        if [ "$rag" = "true" ] && [ -z "$qdrant_host" ]; then
            local qdrant_default="${QDRANT_HOST_STICKY:-}"
            [ -z "$qdrant_default" ] && qdrant_default="$(_derive_qdrant_default "$app_host")"
            qdrant_host="$(prompt_field "Public URL of the Qdrant database" \
                "Where browsers reach Qdrant (REST API; the dashboard is under /dashboard)." \
                "QDRANT_PUBLIC_URL" "$qdrant_default")"
        fi
        if [ -z "$voice" ]; then
            # Off for a fresh install: the engines add several GB of RAM and model
            # downloads. A previous opt-in stays the default so a re-run does not flip it.
            local voice_default="2"
            [ "${VOICE_STICKY:-}" = "true" ] && voice_default="1"
            printf '\n%sInstall Voice (speech-to-text and text-to-speech)%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — run local STT and TTS engines for LiteLLM, the workplace and LibreChat\n' >&2
            printf '  2) No   — skip the voice engines (default)\n' >&2
            local voice_choice
            voice_choice="$(prompt_with_default "  Choose" "$voice_default")"
            case "$voice_choice" in
                1|[Yy]|[Yy]es|YES) voice="true" ;;
                2|[Nn]|[Nn]o|NO)   voice="false" ;;
                *)
                    warn "Unrecognized choice '$voice_choice'; defaulting to disabled."
                    voice="false"
                    ;;
            esac
        fi
        if [ "$voice" = "true" ] && [ -z "$voice_variant" ]; then
            load_localai_variants
            voice_variant="$(_prompt_voice_variant)"
        fi
        if [ -z "$knowledge_map" ]; then
            # Off for a fresh install (ADR 0013): the map pays off once several knowledge
            # sources are connected. A previous opt-in stays the default so a re-run does
            # not flip it.
            local knowledge_map_default="2"
            [ "${KNOWLEDGE_MAP_STICKY:-}" = "true" ] && knowledge_map_default="1"
            printf '\n%sInstall Knowledge Map%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — an MCP directory that tells the chat where knowledge lives, trimmed to the roles of each user\n' >&2
            printf '  2) No   — skip the knowledge map (default)\n' >&2
            local knowledge_map_choice
            knowledge_map_choice="$(prompt_with_default "  Choose" "$knowledge_map_default")"
            case "$knowledge_map_choice" in
                1|[Yy]|[Yy]es|YES) knowledge_map="true" ;;
                2|[Nn]|[Nn]o|NO)   knowledge_map="false" ;;
                *)
                    warn "Unrecognized choice '$knowledge_map_choice'; defaulting to disabled."
                    knowledge_map="false"
                    ;;
            esac
        fi
        if [ -z "$connect" ]; then
            # Off for a fresh install (ADR 0021): the registry serves modules that use
            # saved credentials. A previous opt-in stays the default on a re-run.
            local connect_default="2"
            [ "${CONNECT_STICKY:-}" = "true" ] && connect_default="1"
            printf '\n%sInstall the connection registry%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — one store for the saved credentials of mail, calendar and database accounts\n' >&2
            printf '  2) No   — skip the connection registry (default)\n' >&2
            local connect_choice
            connect_choice="$(prompt_with_default "  Choose" "$connect_default")"
            case "$connect_choice" in
                1|[Yy]|[Yy]es|YES) connect="true" ;;
                2|[Nn]|[Nn]o|NO)   connect="false" ;;
                *)
                    warn "Unrecognized choice '$connect_choice'; defaulting to disabled."
                    connect="false"
                    ;;
            esac
        fi
        if [ -z "$smtp" ]; then
            # Off for a fresh install: the relay needs a mail server only the operator
            # knows. A previous opt-in stays the default so a re-run does not flip it.
            local smtp_default="2"
            [ "${SMTP_STICKY:-}" = "true" ] && smtp_default="1"
            printf '\n%sSend Mail%s\n' "$CYAN" "$NC" >&2
            printf '  1) Yes  — run an internal mail relay that forwards to your mail server (password reset mails)\n' >&2
            printf '  2) No   — the stack sends no mail (default)\n' >&2
            local smtp_choice
            smtp_choice="$(prompt_with_default "  Choose" "$smtp_default")"
            case "$smtp_choice" in
                1|yes) smtp="true" ;;
                2|no)  smtp="false" ;;
                *)
                    warn "Unrecognized choice '$smtp_choice'; defaulting to disabled."
                    smtp="false"
                    ;;
            esac
        fi
        if [ "$smtp" = "true" ]; then
            _prompt_smtp
        fi
        # Asked once per installation; `--ca-bundle` replaces an imported bundle later.
        if [ -z "$ca_bundle" ] && [ ! -f "$CONFIG_DIR/certs/trust/company.pem" ]; then
            ca_bundle="$(_prompt_ca_bundle)" || exit 3
        fi
    else
        if [ -z "$app_host" ] && [ -z "$APP_HOST_STICKY" ]; then
            error "--app-host is required: no prior PAPAIA_HOST to reuse and not running interactively."
            exit 3
        fi
        if [ -z "$auth_provider" ]; then
            auth_provider="${AUTH_PROVIDER_STICKY:-internal_keycloak}"
        fi
        if [ "$auth_provider" = "external_oidc" ] && [ "${AUTH_PROVIDER_STICKY:-}" != "external_oidc" ] && [ -z "$oidc_issuer" ]; then
            error "--oidc-issuer is required: selecting --auth-provider=external_oidc for the first time with no interactive terminal to prompt in."
            exit 3
        fi
        # Sticky reuse for reverse proxy provider in non-interactive mode
        if [ -z "$reverse_proxy_provider" ] && [ -n "${REVERSE_PROXY_PROVIDER_STICKY:-}" ]; then
            reverse_proxy_provider="$REVERSE_PROXY_PROVIDER_STICKY"
        fi
        if [ -z "$npm_admin_host" ] && [ -n "${NPM_ADMIN_HOST_STICKY:-}" ]; then
            npm_admin_host="$NPM_ADMIN_HOST_STICKY"
        fi
        if [ -z "$manager_host" ] && [ -n "${MANAGER_HOST_STICKY:-}" ]; then
            manager_host="$MANAGER_HOST_STICKY"
        fi
        if [ -z "$litellm_host" ] && [ -n "${LITELLM_HOST_STICKY:-}" ]; then
            litellm_host="$LITELLM_HOST_STICKY"
        fi
    fi

    # --allow-direct-port-access is the explicit opt-in for "no proxy at
    # all" (nginx excluded, no external proxy declared). Bash owns
    # interactive confirmation, so ask here -- before invoking Python --
    # rather than after a failure, since the Python side never blocks on
    # its own once this flag is set (the flag IS the authorization).
    if [ "$allow_direct_port_access" -eq 1 ] && [ "$external_reverse_proxy" != "true" ]; then
        case "$app_host" in
            https://*) : ;;  # TLS already in place, nothing unsafe about it
            *)
                if [ "$non_interactive" -eq 0 ] && is_tty; then
                    warn "No reverse proxy and no TLS detected for this configuration."
                    if ! confirm "Continue with services reachable on plain HTTP ports directly?" "N"; then
                        error "Aborted."
                        exit 3
                    fi
                fi
                ;;
        esac
    fi

    [ -n "$smtp" ] && SETUP_SMTP_ARGS+=(--enable-smtp="$smtp")
    [ -n "$smtp_host" ] && SETUP_SMTP_ARGS+=(--smtp-host="$smtp_host")
    [ -n "$smtp_port" ] && SETUP_SMTP_ARGS+=(--smtp-port="$smtp_port")
    [ -n "$smtp_security" ] && SETUP_SMTP_ARGS+=(--smtp-security="$smtp_security")
    [ -n "$smtp_user" ] && SETUP_SMTP_ARGS+=(--smtp-user="$smtp_user")
    [ "$smtp_no_auth" -eq 1 ] && SETUP_SMTP_ARGS+=(--smtp-no-auth)
    [ -n "$smtp_from" ] && SETUP_SMTP_ARGS+=(--smtp-from="$smtp_from")
    [ -n "$smtp_from_name" ] && SETUP_SMTP_ARGS+=(--smtp-from-name="$smtp_from_name")
    SETUP_SMTP_PASSWORD="$smtp_password"
    [ -n "$localai_runtime" ] && SETUP_LOCALAI_ARGS+=(--localai-runtime="$localai_runtime")
    [ -n "$memory" ] && SETUP_MEMORY_ARGS+=(--enable-memory="$memory")
    [ -n "$model_gateway" ] && SETUP_GATEWAY_ARGS+=(--model-gateway="$model_gateway")
    [ -n "$enable_litellm" ] && SETUP_GATEWAY_ARGS+=(--enable-litellm="$enable_litellm")
    [ -n "$gateway_forwards_removed" ] && SETUP_GATEWAY_ARGS+=(--gateway-forwards-removed)
    [ -n "$knowledge_map" ] && SETUP_KNOWLEDGE_MAP_ARGS+=(--enable-knowledge-map="$knowledge_map")
    [ -n "$me" ] && SETUP_ME_ARGS+=(--enable-me="$me")
    [ -n "$me_account_url" ] && SETUP_ME_ARGS+=(--me-account-url="$me_account_url")
    [ -n "$connect" ] && SETUP_CONNECT_ARGS+=(--enable-connect="$connect")
    [ -n "$librechat" ] && SETUP_LIBRECHAT_ARGS+=(--enable-librechat="$librechat")
    # A variant is a property of the enabled profile: when voice ends up off
    # (an explicit --no-voice, a No at the prompt, or an untouched sticky
    # opt-out), no probed or flagged variant may be stored as a choice.
    local voice_final="${voice:-${VOICE_STICKY:-false}}"
    if [ "$voice_final" != "true" ] && [ -n "$voice_variant" ]; then
        warn "--voice-variant is ignored while the voice profile is disabled."
        voice_variant=""
    fi
    local setup_rc=0
    [ "$round" -eq 1 ] && SETUP_ANSWERS_ARGS=(--answers-record="$SETUP_ROUND_RECORD")
    _run_setup_py "$env_name" "$app_host" "$auth_host" "$external_reverse_proxy" "$allow_direct_port_access" "$host_ip" "$force" "$auth_provider" "$oidc_issuer" "$librechat_host" "$web_search" "$localai_host" "$local_ai" "$reranker_model" "$reverse_proxy_provider" "$npm_admin_host" "$manager_host" "$manager" "$litellm_host" "$backup_dir" "$localai_variant" "$rag" "$qdrant_host" "$voice" "$voice_variant" || setup_rc=$?
    SETUP_SMTP_PASSWORD=""
    if [ "$round" -eq 1 ]; then
        # Python stored the record in the configuration directory.
        rm -f "$SETUP_ROUND_RECORD"
    fi
    if [ "$setup_rc" -eq 4 ]; then
        # SETUP_REFUSED: a request that does not fit this installation (a topology for an
        # existing one, a placement that cannot work). The reason is on stderr, nothing
        # was changed.
        return 2
    elif [ "$setup_rc" -ne 0 ]; then
        error "setup failed."
        return 3
    fi
    if [ "${auth_provider:-internal_keycloak}" = "internal_keycloak" ]; then
        _ensure_keycloak_certs
        _macos_local_tls_steps "$non_interactive"
    fi
    _ensure_platform_pki "$ca_bundle" "$non_interactive" || return 3
    local pairing_rc=0
    # The pairings are confirmed on the terminal even after a question round (row 14):
    # its answers do not stand for -y.
    local pairing_interactive="$non_interactive"
    [ "$round" -eq 1 ] && [ "${round_interactive:-0}" -eq 1 ] && pairing_interactive=0
    _setup_pairings "$pairing_interactive" "$approve_pairings" || pairing_rc=$?
    if [ "$pairing_rc" -ne 0 ]; then
        return "$pairing_rc"
    fi
    if [ "$round" -eq 1 ]; then
        _setup_round_backup || return 3
        info "Inputs of this installation: $ROUND_INPUTS of at most 15 (README, \"Question round\")."
        # Row 9: the mail answer file holds the password the relay now keeps; ask to delete it.
        py_cli setup-mail-file-notice || true
    fi
    _setup_module_offer || return 3
    local mode
    mode="$(_topology_mode)" || return 3
    if [ "$mode" = "distributed" ]; then
        _setup_distributed "$non_interactive"
        return
    fi
    # With an external proxy: the forwards to set up there (also 'papaia-ctl proxy list').
    py_cli proxy-list --if-external || warn "The list of forwards could not be built (see above)."
    # With ALERT_MAIL_TO set: how to start the timer that runs the checks (lib/sh/checks.sh).
    if declare -F _checks_timer_offer >/dev/null; then _checks_timer_offer; fi
    if declare -F _overlay_baseline_write >/dev/null; then _overlay_baseline_write; fi
    success "setup complete. Run 'papaia-ctl start' to bring up the stack."
}

# The question round (lib/setup_answers.py): answers from the file or the terminal, each
# checked at once (only a failed question is asked again), then the host measured against
# the chosen size profile -- all before anything is written. Sets ROUND_* and
# SETUP_ROUND_RECORD (a private temporary file Python moves into the configuration).
# With `setup --test-trust-anchor=FILE` the modules of row 6 come from the bill of
# materials of scope `test` read against that key, as in _setup_module_offer; its audit
# row is the one thing the round writes (ADR 0030, amendment 4).
# $1 answer file or empty, $2 1 with a terminal to ask on, $3 the switches, by name.
_setup_round() {
    local answers="$1" interactive="$2" flags="$3" record
    record="$(mktemp "${TMPDIR:-/tmp}/papaia-answers.XXXXXX")" || return 3
    local -a extra=(--record-out="$record" --flags="$flags")
    [ -n "$answers" ] && extra+=(--answers="$answers")
    [ "$interactive" -eq 1 ] && extra+=(--interactive)
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        extra+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
        [ -n "${IMAGES_CORRELATION_ID:-}" ] && extra+=(--correlation-id="$IMAGES_CORRELATION_ID")
    fi
    if ! py_cli setup-round ${extra[@]+"${extra[@]}"}; then
        rm -f "$record"
        return 2
    fi
    ROUND_SIZE_PROFILE=""
    _load_kv setup-round-values --record="$record"
    if [ -z "$ROUND_SIZE_PROFILE" ]; then
        rm -f "$record"
        error "The answers of the question round cannot be read back; nothing was changed."
        return 3
    fi
    if ! py_cli size-check --profile="$ROUND_SIZE_PROFILE"; then
        rm -f "$record"
        return 3
    fi
    SETUP_ROUND_RECORD="$record"
}

# Rows 11, 12 and 15 of the question round: the backup target is marked as this
# installation's, then the keys are generated (shown once, the last eight characters typed
# back) or the named public keys are added.
_setup_round_backup() {
    if ! py_cli backup-target init --backup-dir="$ROUND_BACKUP_DIR"; then
        error "The backup target $ROUND_BACKUP_DIR cannot be set up (see above)."
        return 1
    fi
    if [ "$ROUND_BACKUP_KEY" = "generate" ]; then
        py_cli backup-keygen || return 1
        return 0
    fi
    local entry name
    local -a entries=()
    IFS=',' read -r -a entries <<< "$ROUND_BACKUP_KEY"
    for entry in ${entries[@]+"${entries[@]}"}; do
        name="${entry%%:*}"
        py_cli backup-recipients add --name="$name" --key="${entry#*:}" || return 1
    done
}

# The company CA bundle question (docs/pki.md). The answer is checked at once; a file that
# cannot be used is asked for once more, a second one stops setup (returns 1). Prints the
# accepted path on stdout, empty for no company CA; questions and reasons go to stderr.
_prompt_ca_bundle() {
    local attempt answer
    for attempt in 1 2; do
        answer="$(prompt_field "Company CA certificates" \
            "PEM file with the root certificate(s) of your company PKI, trusted by every container (mail server, database, registry mirror, identity provider). Empty: none." \
            "File" "")"
        [ -z "$answer" ] && return 0
        if py_cli pki-check-bundle --file="$answer" >/dev/null; then
            printf '%s' "$answer"
            return 0
        fi
        [ "$attempt" -eq 1 ] && warn "This file cannot be used; name it once more."
    done
    error "No usable company CA bundle; setup stops. Check the file and run setup again."
    return 1
}

# --ca-bundle=FILE, checked before setup writes anything.
_check_ca_bundle_flag() {
    py_cli pki-check-bundle --file="$1" >/dev/null && return 0
    error "--ca-bundle=$1 cannot be used; nothing was changed."
    return 1
}

# The certificates of the platform PKI and, when given, the company CA bundle in the
# trust bundle (docs/pki.md). `start` issues again; this makes them exist after setup.
# The modules this release offers: Paperless only with its gate in the signed bill of
# materials (lib/module_offer.py). A bill of materials that does not verify stops setup.
_setup_module_offer() {
    # With `setup --test-trust-anchor=FILE` the offer reads the bill of materials of scope
    # `test` against that key, as the pairing step does (lib/sh/trust.sh, ADR 0030).
    local -a anchored=()
    if [ -n "${TEST_TRUST_ANCHOR:-}" ]; then
        anchored+=(--test-trust-anchor="$TEST_TRUST_ANCHOR")
        [ -n "${IMAGES_CORRELATION_ID:-}" ] && anchored+=(--correlation-id="$IMAGES_CORRELATION_ID")
    fi
    if ! py_cli module-offer ${anchored[@]+"${anchored[@]}"}; then
        error "The modules of the bill of materials cannot be shown (see above)."
        return 3
    fi
}

# The platform PKI and, behind the bundled proxy with `tls: internal`, the edge CA and its
# leaves (ADR 0035); on a Mac the offer to trust the edge CA follows.
_ensure_platform_pki() {
    local bundle="$1" non_interactive="${2:-1}"
    info "Issuing the certificates of the platform PKI and the edge..."
    py_cli pki-issue || return 1
    if [ -n "$bundle" ]; then
        py_cli pki-import-bundle --file="$bundle" || return 1
    fi
    _macos_edge_tls_steps "$non_interactive"
}

# Whether this config dir holds an installation that completed a setup: PAPAIA_VERSION is
# stamped by the first setup that got as far as writing its configuration.
_installation_exists() {
    [ -f "$CONFIG_DIR/.env" ] && grep -q '^PAPAIA_VERSION=..*' "$CONFIG_DIR/.env"
}

# Asks whether papAIa runs on one machine or several, and for a distributed installation
# its nodes and the placement. Fills SETUP_TOPOLOGY_ARGS.
_prompt_topology() {
    printf '\n%sWhere does papAIa run?%s\n' "$CYAN" "$NC" >&2
    printf '  1) On this machine (default)\n' >&2
    printf '  2) On two machines — e.g. ingress, identity and the LLM gateway on an edge node in a DMZ\n' >&2
    printf '     (for more machines, pass --node per machine or --topology-file to setup)\n' >&2
    local choice
    choice="$(prompt_with_default "  Choose" "1")"
    case "$choice" in
        2|distributed|several) : ;;
        *) return 0 ;;
    esac
    local controller controller_address edge edge_address edge_ssh link_port
    controller="$(prompt_field "This machine" \
        "The controller: it runs papaia-ctl and keeps the configuration and the keys." \
        "Node name" "internal")"
    controller_address="$(prompt_field "Address of $controller" \
        "Where the other nodes reach this machine (an IP address)." "Address" "")"
    edge="$(prompt_field "Second machine" "The node at the network edge." "Node name" "edge")"
    edge_address="$(prompt_field "Address of $edge" \
        "Where this machine reaches it (an IP address)." "Address" "")"
    edge_ssh="$(prompt_field "SSH login on $edge" \
        "The unprivileged user papaia-ctl uses there, and the SSH host and port." \
        "USER@HOST[:PORT]" "papaia@$edge_address")"
    printf '\n%sWhat runs on %s%s\n' "$CYAN" "$edge" "$NC" >&2
    printf '  1) Nginx Proxy Manager, Keycloak, the mail relay and LiteLLM (dmz-split, default)\n' >&2
    printf '  2) Nginx Proxy Manager and LiteLLM; Keycloak stays here (dmz-edge)\n' >&2
    printf '  3) Choose per service\n' >&2
    printf '  4) As 1, plus a second Nginx Proxy Manager here for the internal URLs and add-ons\n' >&2
    printf '     (the URLs of the services here move to it, such as the chat, Mein Bereich, the\n' >&2
    printf '     workplace and the main address; topology.ingress gives one back to the edge)\n' >&2
    choice="$(prompt_with_default "  Choose" "1")"
    # Options appended to a node's --node spec: the admin URL of a second proxy there.
    local controller_extra="" edge_extra="" proxies=""
    local -a places=()
    case "$choice" in
        2|dmz-edge) places+=(--preset=dmz-edge) ;;
        3)
            local service node
            for service in nginx keycloak smtp litellm librechat localai; do
                if [ "$service" = "nginx" ]; then
                    node="$(prompt_with_default \
                        "  Node for nginx ($controller, $edge, or both as $edge,$controller)" "$controller")"
                    proxies="$node"
                else
                    node="$(prompt_with_default "  Node for $service ($controller or $edge)" "$controller")"
                fi
                places+=(--place="$service=$node")
                # Web search runs with LibreChat while both are on, so it is placed with it.
                [ "$service" = "librechat" ] && places+=(--place="websearch=$node")
            done
            ;;
        4) places+=(--preset=dmz-split --place="nginx=$edge,$controller"); proxies="$edge,$controller" ;;
        *) places+=(--preset=dmz-split) ;;
    esac
    # Every proxy after the first has an admin UI of its own (the first keeps
    # NPM_ADMIN_HOST, asked later).
    local proxy admin_url
    local -a further=()
    [ -n "$proxies" ] && IFS=',' read -r -a further <<< "$proxies"
    local index
    for ((index = 1; index < ${#further[@]}; index++)); do
        proxy="${further[$index]}"
        admin_url="$(prompt_field "Admin UI of the proxy on $proxy" \
            "The public URL of this proxy's Nginx Proxy Manager admin UI, e.g. https://npm-$proxy.example.org." \
            "URL" "")"
        [ "$proxy" = "$controller" ] && controller_extra=",npm_admin_host=$admin_url"
        [ "$proxy" = "$edge" ] && edge_extra=",npm_admin_host=$admin_url"
    done
    SETUP_TOPOLOGY_ARGS=(--topology=distributed --controller="$controller"
        --node="$controller=$controller_address$controller_extra"
        --node="$edge=$edge_address,ssh=$edge_ssh$edge_extra" ${places[@]+"${places[@]}"})
    link_port="$(prompt_field "Link port" \
        "The one port the nodes connect to each other on (mutual TLS)." "Port" "7443")"
    SETUP_TOPOLOGY_ARGS+=(--link-port="$link_port")
}

# After the setup of a distributed installation: the bundles once more (now with the
# Keycloak certificates), what was decided, what the firewalls must allow, and the nodes
# that still need enrolling. $1 = 1 for a non-interactive run.
_setup_distributed() {
    local non_interactive="$1"
    if declare -F _overlay_baseline_write >/dev/null; then _overlay_baseline_write; fi
    py_cli topology-project >/dev/null
    info "Topology:"
    py_cli topology-show
    info "Connections between the nodes (open these in the firewalls; papaia-ctl does not):"
    py_cli topology-firewall
    local name pending=0
    while IFS= read -r name; do
        name="${name%$'\r'}"
        [ -z "$name" ] && continue
        pending=1
        local archive="$CONFIG_DIR/nodes/$name/papaia-join-$name.tar.gz"
        if ! py_cli node-join-bundle --name="$name" --output="$archive" >/dev/null; then
            warn "Node $name is not enrolled yet, and its join archive could not be written (see above)."
            warn "  Write it once that is fixed: 'papaia-ctl node join-bundle $name'."
            continue
        fi
        warn "Node $name is not enrolled yet. Copy $archive to it and run there, as root:"
        warn "    tar -xzf papaia-join-$name.tar.gz && sudo ./papaia-join-$name/install.sh"
        warn "  then confirm its host key with 'papaia-ctl node check $name'."
    done < <(py_cli node-pending)
    if [ "$pending" -eq 1 ]; then
        success "setup complete. Enrol the nodes above, then run 'papaia-ctl start'."
        return 0
    fi
    info "Preflight:"
    if ! py_cli cluster-preflight; then
        error "A node is not ready (see above). Fix it, then run 'papaia-ctl start'."
        return 3
    fi
    if [ "$non_interactive" -eq 0 ] && is_tty && confirm "Start the installation now?" "Y"; then
        cmd_start --config-dir="$CONFIG_DIR"
        return
    fi
    success "setup complete. Run 'papaia-ctl start' to bring up the installation."
}

# The pre-fill of a core interface on the local edge (`<label>.<env>.papaia.localhost`
# with the edge port, E-35), empty where that scheme does not apply. One derivation for
# both paths: resolve.edge_url_default, which setup -y applies. Reads the caller's
# env_name, reverse_proxy_provider and allow_direct_port_access (cmd_setup).
_derive_edge_default() {
    py_cli derive-edge-url "$1" "$2" "${env_name:-papaia}" \
        "${reverse_proxy_provider:-${REVERSE_PROXY_PROVIDER_STICKY:-}}" \
        "${allow_direct_port_access:-0}"
}

_derive_auth_default() {
    # The prompt's pre-fill for an app host the defaults did not know yet. One
    # derivation for both paths: resolve.derive_auth_host_default, which setup -y
    # applies, with the installation's KEYCLOAK_EXT_PORT from defaults.
    local edge
    edge="$(_derive_edge_default auth "$1")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    py_cli derive-auth-host "$1" "${KEYCLOAK_EXT_PORT:-8110}"
}

# The scheme and host of an app host as a browser on this machine reaches a plain-http
# port of it: host.docker.internal over plain http becomes localhost, because the bundled
# Keycloak serves https on that name and HSTS covers every port. The authoritative
# derivation is resolve.browser_host.
_browser_base() {
    case "$1" in
        http://host.docker.internal|http://host.docker.internal[:/]*) printf 'http://localhost' ;;
        *) printf '%s' "$1" | sed -E 's#^(https?://[^:/]+).*#\1#' ;;
    esac
}

_derive_litellm_default() {
    local host="$1" port="${LITELLM_EXT_PORT:-8200}" edge
    edge="$(_derive_edge_default litellm "$host")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    printf '%s:%s' "$(_browser_base "$host")" "$port"
}

_derive_localai_default() {
    local host="$1" port="${LOCALAI_EXT_PORT:-8080}" base edge
    edge="$(_derive_edge_default localai "$host")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    base="$(printf '%s' "$host" | sed -E 's#^(https?://[^:/]+).*#\1#')"
    printf '%s:%s' "$base" "$port"
}

# Menu position of a variant. The slots are fixed so the numbering stays the
# same no matter what was detected -- the operator's muscle memory and any
# copy-pasted instructions keep working on a host without a GPU.
_localai_variant_slot() {
    case "$1" in
        nvidia-cuda-12|nvidia-cuda-13) printf '1' ;;
        hipblas)                       printf '2' ;;
        intel)                         printf '3' ;;
        vulkan)                        printf '4' ;;
        *)                             printf '5' ;;
    esac
}

# One menu line: title, what detection found, and any unmet prerequisite.
_localai_variant_option() {
    local number="$1" title="$2" variant="$3" label="$4" warning="$5" marker=""
    [ -n "$variant" ] && [ "$variant" = "${LOCALAI_VARIANT_RECOMMENDED:-}" ] && marker="  (recommended)"
    printf '  %s) %-20s %s%s\n' "$number" "$title" "$label" "$marker" >&2
    [ -n "$warning" ] && printf '     %s%s%s\n' "$YELLOW" "$warning" "$NC" >&2
    return 0
}

# Picking a variant the host does not currently expose is allowed on purpose --
# an operator may run setup before installing the driver or container runtime --
# but it must not pass silently.
_localai_variant_unverified() {
    warn "$1 was not detected on this host. Install the driver and container runtime before starting the stack, or re-run setup and choose CPU."
}

# How long `docker info` may take before the engine counts as unknown. The Python side
# (envtree._is_docker_desktop) waits as long.
_DOCKER_INFO_TIMEOUT_SECONDS=15

# The engine `docker info` reports ("Docker Desktop", ...), or nothing when the CLI is
# missing, the daemon refuses, or it does not answer in time: a daemon that hangs must not
# hold the prompt. Bash 3.2 and macOS have no `timeout`, so the call runs in the
# background and is stopped after the limit.
_docker_engine_name() {
    local out pid ticks=0
    out="$(mktemp "${TMPDIR:-/tmp}/papaia-docker-info.XXXXXX")" || return 0
    docker info --format '{{.OperatingSystem}}' >"$out" 2>/dev/null &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$ticks" -ge $((_DOCKER_INFO_TIMEOUT_SECONDS * 5)) ]; then
            kill "$pid" 2>/dev/null || true
            break
        fi
        sleep 0.2
        ticks=$((ticks + 1))
    done
    if wait "$pid" 2>/dev/null; then
        cat "$out"
    fi
    rm -f "$out"
}

# Asks whether to run papaia-manager; prints "true" or "false". On macOS the manager runs
# on Docker Desktop only (README, papaia-manager), so with another engine the default is
# no, unless a previous run said yes.
_prompt_manager() {
    local manager_default="1" on_mac=0
    [ "${MANAGER_STICKY:-}" = "false" ] && manager_default="2"
    if [ "$(uname -s)" = "Darwin" ] && [ "${MANAGER_STICKY:-}" != "true" ] \
        && [ "$(_docker_engine_name)" != "Docker Desktop" ]; then
        on_mac=1
        manager_default="2"
    fi
    local yes_default="" no_default=""
    if [ "$manager_default" = "1" ]; then yes_default=" (default)"; else no_default=" (default)"; fi
    printf '\n%sEnable Extension Manager%s\n' "$CYAN" "$NC" >&2
    printf '  1) Yes  — run papaia-manager, the web UI for installing and updating addons%s\n' "$yes_default" >&2
    printf '  2) No   — skip papaia-manager (the core runs without it)%s\n' "$no_default" >&2
    if [ "$on_mac" -eq 1 ]; then
        printf '  On macOS papaia-manager needs Docker Desktop; see "papaia-manager" in README.md.\n' >&2
    fi
    local manager_choice
    manager_choice="$(prompt_with_default "  Choose" "$manager_default")"
    case "$manager_choice" in
        1|yes) echo "true" ;;
        2|no)  echo "false" ;;
        *)
            warn "Unrecognized choice '$manager_choice'; defaulting to disabled."
            echo "false"
            ;;
    esac
}

# Why LocalAI cannot run natively here, or nothing when it can: an Apple Silicon Mac whose
# Docker is Docker Desktop (LiteLLM reaches the process at host.docker.internal). ADR 0012.
# A Docker that does not answer is named as such, since starting Docker Desktop fixes it.
_NATIVE_DOCKER_SILENT="Docker does not answer; start Docker Desktop and run setup again"

_native_localai_why_not() {
    local system machine engine
    system="$(uname -s)"
    machine="$(uname -m)"
    if [ "$system" != "Darwin" ] || [ "$machine" != "arm64" ]; then
        echo "this host is $system/$machine, not an Apple Silicon Mac"
        return 0
    fi
    engine="$(_docker_engine_name)"
    if [ -z "$engine" ]; then
        echo "$_NATIVE_DOCKER_SILENT"
    elif [ "$engine" != "Docker Desktop" ]; then
        echo "Docker here is '$engine', not Docker Desktop"
    fi
}

_native_localai_host() {
    [ -z "$(_native_localai_why_not)" ]
}

# A stored LOCALAI_RUNTIME=native on a host that cannot run it: back to the container, and
# say why, so the operator can return with --localai-runtime=native where it works.
_localai_native_left_behind() {
    warn "LocalAI was set to run natively, but $1."
    warn "Switching LocalAI back to its container. On an Apple Silicon Mac with Docker Desktop running,"
    warn "  'papaia-ctl setup --localai-runtime=native' selects the native runtime again."
}

# A stored LOCALAI_RUNTIME=native on an Apple Silicon Mac whose Docker does not answer:
# Docker Desktop is most likely only stopped, and the CPU container may not fit next to the
# seeded models, so the operator decides, with native as the default.
_localai_native_docker_silent() {
    warn "LocalAI runs natively here, but Docker does not answer. Start Docker Desktop before"
    warn "  'papaia-ctl start'; choose the container only to run LocalAI on the CPU."
}

# Asks where LocalAI runs on an Apple Silicon Mac; prints "native" or "container".
_prompt_localai_runtime() {
    local runtime_default="1"
    [ "${LOCALAI_RUNTIME_STICKY:-}" = "container" ] && runtime_default="2"
    local native_default=" (default)" container_default=""
    if [ "$runtime_default" = "2" ]; then native_default=""; container_default=" (default)"; fi
    printf '\n%sLocalAI on this Mac%s\n' "$CYAN" "$NC" >&2
    printf '  1) Native     — run LocalAI as a process on the Apple GPU (Metal)%s\n' "$native_default" >&2
    printf '  2) Container  — run LocalAI in Docker Desktop, on the CPU only%s\n' "$container_default" >&2
    local runtime_choice
    runtime_choice="$(prompt_with_default "  Choose" "$runtime_default")"
    case "$runtime_choice" in
        1|native) echo "native" ;;
        2|container) echo "container" ;;
        *)
            warn "Unrecognized choice '$runtime_choice'; keeping LocalAI in its container."
            echo "container"
            ;;
    esac
}

# Asks which LocalAI accelerator image to install. Everything the operator sees
# goes to stderr; only the chosen variant id reaches stdout.
_prompt_localai_variant() {
    printf '\n%sLocalAI Image%s\n' "$CYAN" "$NC" >&2
    # Normally a no-op: cmd_setup probes in the parent shell before this
    # subshell, so the flag survives for the voice prompt. The call stays as
    # the safety net for a caller that did not.
    load_localai_variants

    local default_slot
    if [ -n "${LOCALAI_VARIANT_STICKY:-}" ]; then
        default_slot="$(_localai_variant_slot "$LOCALAI_VARIANT_STICKY")"
    else
        default_slot="$(_localai_variant_slot "${LOCALAI_VARIANT_RECOMMENDED:-cpu}")"
    fi

    printf '\n  The GPU images need the matching host prerequisites to be in place already:\n' >&2
    printf '    NVIDIA  proprietary driver + NVIDIA Container Toolkit\n' >&2
    printf '    AMD     ROCm kernel driver (provides /dev/kfd)\n' >&2
    printf '    Intel   none - the backend ships its own driver\n' >&2
    printf '    Vulkan  a Vulkan-capable GPU driver on the host\n' >&2
    printf '  The stack does not install any of these. Detection below reports only what\n' >&2
    printf '  this host exposes right now.\n\n' >&2

    _localai_variant_option 1 "NVIDIA GPU (CUDA)" \
        "${LOCALAI_VARIANT_NVIDIA:-}" "${LOCALAI_VARIANT_NVIDIA_LABEL:-}" "${LOCALAI_VARIANT_NVIDIA_WARN:-}"
    _localai_variant_option 2 "AMD GPU (ROCm)" \
        "${LOCALAI_VARIANT_AMD:-}" "${LOCALAI_VARIANT_AMD_LABEL:-}" "${LOCALAI_VARIANT_AMD_WARN:-}"
    _localai_variant_option 3 "Intel GPU (SYCL)" \
        "${LOCALAI_VARIANT_INTEL:-}" "${LOCALAI_VARIANT_INTEL_LABEL:-}" "${LOCALAI_VARIANT_INTEL_WARN:-}"
    _localai_variant_option 4 "Vulkan (generic)" \
        "${LOCALAI_VARIANT_VULKAN:-}" "${LOCALAI_VARIANT_VULKAN_LABEL:-}" "${LOCALAI_VARIANT_VULKAN_WARN:-}"
    _localai_variant_option 5 "CPU only" \
        "${LOCALAI_VARIANT_CPU:-cpu}" "${LOCALAI_VARIANT_CPU_LABEL:-runs on any hardware}" ""

    local choice variant
    choice="$(prompt_with_default "  Choose" "$default_slot")"
    case "$choice" in
        1|nvidia)
            variant="${LOCALAI_VARIANT_NVIDIA:-}"
            # Unknown driver means an unknown CUDA major; the newest published
            # image is the better guess than refusing the choice outright.
            [ -z "$variant" ] && { variant="nvidia-cuda-13"; _localai_variant_unverified "An NVIDIA GPU"; }
            ;;
        2|amd|hipblas)
            variant="hipblas"
            [ -z "${LOCALAI_VARIANT_AMD:-}" ] && _localai_variant_unverified "An AMD GPU with ROCm"
            ;;
        3|intel)
            variant="intel"
            [ -z "${LOCALAI_VARIANT_INTEL:-}" ] && _localai_variant_unverified "An Intel GPU"
            ;;
        4|vulkan)
            variant="vulkan"
            [ -z "${LOCALAI_VARIANT_VULKAN:-}" ] && _localai_variant_unverified "A Vulkan-capable GPU"
            ;;
        5|cpu) variant="cpu" ;;
        *)
            warn "Unrecognized choice '$choice'; defaulting to the CPU image."
            variant="cpu"
            ;;
    esac
    printf '%s' "$variant"
}

# Asks which image the voice TTS engine should run on. The catalogue is
# shorter than LocalAI's -- upstream publishes only CUDA-12.8 and ROCm
# accelerator builds of the pinned commit. Everything the operator sees goes
# to stderr; only the chosen variant id reaches stdout.
_prompt_voice_variant() {
    printf '\n%sVoice TTS Image%s\n' "$CYAN" "$NC" >&2
    # Normally a no-op; see _prompt_localai_variant.
    load_localai_variants

    # The sticky choice wins; otherwise the detection recommendation decides
    # (VOICE_VARIANT_RECOMMENDED, the value --voice-variant=auto resolves to;
    # it already applies the CUDA floor of the nvidia image).
    local default_variant="${VOICE_VARIANT_STICKY:-}"
    [ -n "$default_variant" ] || default_variant="${VOICE_VARIANT_RECOMMENDED:-cpu}"
    local default_slot
    case "$default_variant" in
        nvidia)  default_slot="1" ;;
        hipblas) default_slot="2" ;;
        *)       default_slot="3" ;;
    esac

    printf '\n  On the CPU the TTS engine is slower than real time, so spoken replies in\n' >&2
    printf '  LibreChat default to the browser voice. A GPU makes the local voice fast\n' >&2
    printf '  enough for live playback. The GPU images need the matching host\n' >&2
    printf '  prerequisites in place already (NVIDIA: driver + Container Toolkit;\n' >&2
    printf '  AMD: ROCm kernel driver); the stack does not install them.\n\n' >&2

    # The voice-specific warning (the CUDA floor of the TTS image) outranks
    # the generic toolkit warning when both would apply.
    _localai_variant_option 1 "NVIDIA GPU (CUDA)" \
        "${LOCALAI_VARIANT_NVIDIA:-}" "${LOCALAI_VARIANT_NVIDIA_LABEL:-}" \
        "${VOICE_VARIANT_NVIDIA_WARN:-${LOCALAI_VARIANT_NVIDIA_WARN:-}}"
    _localai_variant_option 2 "AMD GPU (ROCm)" \
        "${LOCALAI_VARIANT_AMD:-}" "${LOCALAI_VARIANT_AMD_LABEL:-}" "${LOCALAI_VARIANT_AMD_WARN:-}"
    _localai_variant_option 3 "CPU only" \
        "${LOCALAI_VARIANT_CPU:-cpu}" "${LOCALAI_VARIANT_CPU_LABEL:-runs on any hardware}" ""

    local choice variant
    choice="$(prompt_with_default "  Choose" "$default_slot")"
    case "$choice" in
        1|nvidia)
            variant="nvidia"
            [ -z "${LOCALAI_VARIANT_NVIDIA:-}" ] && _localai_variant_unverified "An NVIDIA GPU"
            ;;
        2|amd|hipblas)
            variant="hipblas"
            [ -z "${LOCALAI_VARIANT_AMD:-}" ] && _localai_variant_unverified "An AMD GPU with ROCm"
            ;;
        3|cpu) variant="cpu" ;;
        *)
            warn "Unrecognized choice '$choice'; defaulting to the CPU image."
            variant="cpu"
            ;;
    esac
    printf '%s' "$variant"
}

_derive_manager_default() {
    # Best-effort bash-side prefill for the papaia-manager URL prompt; the
    # authoritative derivation lives in resolve.derive_manager_url_default.
    local host="$1" port="${MANAGER_EXT_PORT:-8120}" edge
    edge="$(_derive_edge_default manager "$host")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    printf '%s:%s' "$(_browser_base "$host")" "$port"
}

_derive_qdrant_default() {
    # Best-effort bash-side prefill for the Qdrant URL prompt; the authoritative
    # derivation lives in resolve.derive_qdrant_url_default.
    local host="$1" port="${QDRANT_EXT_PORT:-6333}" edge
    edge="$(_derive_edge_default qdrant "$host")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    printf '%s:%s' "$(_browser_base "$host")" "$port"
}

_derive_librechat_default() {
    # Best-effort bash-side prefill for the LibreChat URL prompt; the
    # authoritative derivation lives in resolve.derive_librechat_url_default.
    # host.docker.internal over plain HTTP -> localhost (Secure-cookie reason);
    # otherwise keep the app host, appending the LibreChat port.
    local host="$1" port="${LIBRECHAT_EXT_PORT:-8000}" base edge
    edge="$(_derive_edge_default chat "$host")"
    if [ -n "$edge" ]; then
        printf '%s' "$edge"
        return 0
    fi
    case "$host" in
        http://host.docker.internal*) printf 'http://localhost:%s' "$port" ;;
        *)
            base="$(printf '%s' "$host" | sed -E 's#^(https?://[^:/]+).*#\1#')"
            printf '%s:%s' "$base" "$port" ;;
    esac
}

_run_setup_py() {
    local env_name="$1" app_host="$2" auth_host="$3" external_rp="$4" allow_direct="$5" host_ip="$6" force="$7"
    local auth_provider="$8" oidc_issuer="$9" librechat_host="${10}" web_search="${11}"
    local localai_host="${12}" local_ai="${13}" reranker_model="${14}" reverse_proxy_provider="${15:-}" npm_admin_host="${16:-}" manager_host="${17:-}" manager="${18:-}" litellm_host="${19:-}" backup_dir="${20:-}" localai_variant="${21:-}"
    local rag="${22:-}" qdrant_host="${23:-}" voice="${24:-}" voice_variant="${25:-}"
    local -a extra=()
    [ -n "$app_host" ] && extra+=(--app-host="$app_host")
    [ -n "$auth_host" ] && extra+=(--auth-host="$auth_host")
    [ -n "$librechat_host" ] && extra+=(--librechat-host="$librechat_host")
    [ -n "$litellm_host" ] && extra+=(--litellm-host="$litellm_host")
    [ -n "$localai_host" ] && extra+=(--localai-host="$localai_host")
    [ -n "$manager_host" ] && extra+=(--manager-host="$manager_host")
    [ -n "$qdrant_host" ] && extra+=(--qdrant-host="$qdrant_host")
    [ -n "$npm_admin_host" ] && extra+=(--npm-admin-host="$npm_admin_host")
    [ -n "$auth_provider" ] && extra+=(--auth-provider="$auth_provider")
    [ -n "$oidc_issuer" ] && extra+=(--oidc-issuer="$oidc_issuer")
    [ -n "$reverse_proxy_provider" ] && extra+=(--reverse-proxy-provider="$reverse_proxy_provider")
    [ -n "$external_rp" ] && extra+=(--external-reverse-proxy="$external_rp")
    [ -n "$web_search" ] && extra+=(--enable-web-search="$web_search")
    [ -n "$local_ai" ] && extra+=(--enable-local-ai="$local_ai")
    [ -n "$localai_variant" ] && extra+=(--localai-variant="$localai_variant")
    [ -n "$manager" ] && extra+=(--enable-manager="$manager")
    [ -n "$rag" ] && extra+=(--enable-rag="$rag")
    [ -n "$voice" ] && extra+=(--enable-voice="$voice")
    [ -n "$voice_variant" ] && extra+=(--voice-variant="$voice_variant")
    [ -n "$reranker_model" ] && extra+=(--reranker-model="$reranker_model")
    [ -n "$backup_dir" ] && extra+=(--backup-dir="$backup_dir")
    [ -n "$host_ip" ] && extra+=(--host-ip="$host_ip")
    [ "$allow_direct" = "1" ] && extra+=(--allow-direct-port-access)
    [ "$force" = "1" ] && extra+=(--force)
    # The mail relay flags are collected by cmd_setup; empty on the re-render paths.
    if [ "${#SETUP_SMTP_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_SMTP_ARGS[@]+"${SETUP_SMTP_ARGS[@]}"})
    fi
    if [ "${#SETUP_TOPOLOGY_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_TOPOLOGY_ARGS[@]+"${SETUP_TOPOLOGY_ARGS[@]}"})
    fi
    # _run_setup_py already takes 23 positional arguments; new ones come bundled.
    if [ "${#SETUP_LOCALAI_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_LOCALAI_ARGS[@]+"${SETUP_LOCALAI_ARGS[@]}"})
    fi
    if [ "${#SETUP_KNOWLEDGE_MAP_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_KNOWLEDGE_MAP_ARGS[@]+"${SETUP_KNOWLEDGE_MAP_ARGS[@]}"})
    fi
    if [ "${#SETUP_MEMORY_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_MEMORY_ARGS[@]+"${SETUP_MEMORY_ARGS[@]}"})
    fi
    if [ "${#SETUP_SANDBOX_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_SANDBOX_ARGS[@]+"${SETUP_SANDBOX_ARGS[@]}"})
    fi
    if [ "${#SETUP_RAG_DOCLING_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_RAG_DOCLING_ARGS[@]+"${SETUP_RAG_DOCLING_ARGS[@]}"})
    fi
    if [ "${#SETUP_ME_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_ME_ARGS[@]+"${SETUP_ME_ARGS[@]}"})
    fi
    if [ "${#SETUP_CONNECT_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_CONNECT_ARGS[@]+"${SETUP_CONNECT_ARGS[@]}"})
    fi
    if [ "${#SETUP_CONNECT_KEYSERVICE_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_CONNECT_KEYSERVICE_ARGS[@]+"${SETUP_CONNECT_KEYSERVICE_ARGS[@]}"})
    fi
    if [ "${#SETUP_GATEWAY_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_GATEWAY_ARGS[@]+"${SETUP_GATEWAY_ARGS[@]}"})
    fi
    if [ "${#SETUP_LIBRECHAT_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_LIBRECHAT_ARGS[@]+"${SETUP_LIBRECHAT_ARGS[@]}"})
    fi
    if [ "${#SETUP_ANSWERS_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_ANSWERS_ARGS[@]+"${SETUP_ANSWERS_ARGS[@]}"})
    fi
    if [ "${#SETUP_NETWORK_ARGS[@]}" -gt 0 ]; then
        extra+=(${SETUP_NETWORK_ARGS[@]+"${SETUP_NETWORK_ARGS[@]}"})
    fi
    # The password travels in the environment of this one call, never in an argument
    # (the process list shows arguments). Python takes it out of the environment.
    PAPAIA_SMTP_PASSWORD="${SETUP_SMTP_PASSWORD:-}" py_cli setup --env="$env_name" ${extra[@]+"${extra[@]}"}
}

# Asks for the mail server behind the relay. Fills the smtp_* variables of cmd_setup
# (bash scoping: they are the caller's locals) and skips whatever a flag already gave.
_prompt_smtp() {
    if [ -z "$smtp_host" ]; then
        smtp_host="$(prompt_field "Mail server" \
            "The server the relay forwards your mail to, e.g. smtp.example.org (no scheme, no port)." \
            "SMTP_RELAY_UPSTREAM_HOST" "${SMTP_HOST_STICKY:-}")"
    fi
    if [ -z "$smtp_security" ]; then
        local security_default="1"
        [ "${SMTP_SECURITY_STICKY:-}" = "tls" ] && security_default="2"
        [ "${SMTP_SECURITY_STICKY:-}" = "none" ] && security_default="3"
        printf '\n%sConnection to the mail server%s\n' "$CYAN" "$NC" >&2
        printf '  1) STARTTLS  — encrypted, usually port 587 (default)\n' >&2
        printf '  2) TLS       — encrypted from the first byte, usually port 465\n' >&2
        printf '  3) None      — no encryption and no login; only for a trusted network or a test server\n' >&2
        local security_choice
        security_choice="$(prompt_with_default "  Choose" "$security_default")"
        case "$security_choice" in
            1|starttls) smtp_security="starttls" ;;
            2|tls)      smtp_security="tls" ;;
            3|none)     smtp_security="none" ;;
            *)
                warn "Unrecognized choice '$security_choice'; defaulting to STARTTLS."
                smtp_security="starttls"
                ;;
        esac
    fi
    if [ -z "$smtp_port" ]; then
        local port_default="587"
        [ "$smtp_security" = "tls" ] && port_default="465"
        [ "$smtp_security" = "none" ] && port_default="25"
        # A stored port belongs to the stored mode; another mode gets its own default.
        [ -n "${SMTP_PORT_STICKY:-}" ] && [ "$smtp_security" = "${SMTP_SECURITY_STICKY:-}" ] && \
            port_default="$SMTP_PORT_STICKY"
        smtp_port="$(prompt_field "Port" "" "SMTP_RELAY_UPSTREAM_PORT" "$port_default")"
    fi
    if [ "$smtp_security" = "none" ]; then
        # A login would go out unencrypted; setup refuses that, so none is asked for.
        [ -z "$smtp_user" ] && smtp_no_auth=1
    elif [ "$smtp_no_auth" -eq 0 ] && [ -z "$smtp_user" ]; then
        local login_default="1"
        [ -n "${SMTP_HOST_STICKY:-}" ] && [ -z "${SMTP_USER_STICKY:-}" ] && login_default="2"
        printf '\n%sLogin%s\n' "$CYAN" "$NC" >&2
        printf '  1) Yes  — the mail server needs a login (default)\n' >&2
        printf '  2) No   — the mail server accepts mail from this host without one\n' >&2
        local login_choice
        login_choice="$(prompt_with_default "  Choose" "$login_default")"
        case "$login_choice" in
            2|no) smtp_no_auth=1 ;;
            *)
                smtp_user="$(prompt_field "Login name" "" "SMTP_RELAY_UPSTREAM_USER" "${SMTP_USER_STICKY:-}")"
                ;;
        esac
    fi
    if [ -n "$smtp_user" ] && [ -z "$smtp_password" ]; then
        local password_hint=""
        [ "${SMTP_PASSWORD_STORED:-}" = "true" ] && [ "$smtp_user" = "${SMTP_USER_STICKY:-}" ] && \
            password_hint="Enter keeps the stored one"
        printf '\n%sPassword%s\n' "$CYAN" "$NC" >&2
        smtp_password="$(prompt_secret "  Password of $smtp_user" "$password_hint")"
    fi
    if [ -z "$smtp_from" ]; then
        smtp_from="$(prompt_field "Sender address" \
            "Mails are sent from this address, e.g. noreply@example.org. Your provider may only accept addresses it knows." \
            "SMTP_RELAY_FROM_ADDRESS" "${SMTP_FROM_STICKY:-}")"
    fi
    # No question for the sender name: every mail goes out under the name of the
    # installation (overlay/platform/branding.yaml), whichever module sends it.
}

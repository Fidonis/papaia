# shellcheck shell=bash
# papaia-ctl — the runtime environment that runs lib.cli (tools/lib/ctl_runtime.py).
# Sourced by tools/papaia-ctl; not executable on its own.
#
# `setup`, `upgrade` and `rollback` (the way back of an upgrade) build the environment of
# tools/runtime.lock with the base interpreter, or reuse it, and point
# tools/.runtime/current at it. `hostnames`, `doctor` and `restore`, which run before setup
# on a fresh checkout or after the loss of the host, build it the same way when the
# checkout has none yet. Every other command only checks it and stops with one line when it
# is missing, stale or unsafe. lib.cli always runs as tools/.runtime/current/bin/python, by
# absolute path and with -P (the caller's working directory is not on its path): PATH and
# sudo's secure_path only matter while an environment is built.
#
# In a container (the management panel) the three commands build in
# tools/.runtime-container instead, on the container's interpreter, and never change
# tools/.runtime, which belongs to the host. When a container left the host without a usable
# environment, any command on the host builds it again (ctl_runtime.rebuild_reason).

CTL_RUNTIME_DIR="$REPO_ROOT/tools/.runtime"
CTL_RUNTIME_CONTAINER_DIR="$REPO_ROOT/tools/.runtime-container"

# The numeric owner of a path (portable: GNU and BSD `ls -n` agree on the columns).
_ctl_runtime_uid() {
    local line uid
    line="$(ls -ldn "$1" 2>/dev/null)" || return 1
    read -r _ _ uid _ <<< "$line"
    [[ "$uid" =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "$uid"
}

# Prints why the directory tree $1 cannot be trusted to run as root: an entry writable by
# the group or by everyone, or owned by neither root nor the owner of tools/. $2 1 for the
# directory itself only, 2 for the tree without its site-packages and dist-packages (the
# standard library of the base). Checked before the environment's interpreter ever runs.
_ctl_runtime_unsafe() {
    local path="$1" mode="${2:-0}" owner found
    local -a depth=() skip=()
    [ "$mode" = "1" ] && depth=(-maxdepth 0)
    [ "$mode" = "2" ] && skip=(\( -name site-packages -o -name dist-packages \) -prune -o)
    owner="$(_ctl_runtime_uid "$REPO_ROOT/tools")" || { echo "$REPO_ROOT/tools cannot be read"; return 0; }
    found="$(find "$path" ${depth[@]+"${depth[@]}"} ${skip[@]+"${skip[@]}"} \
        \( ! -uid 0 ! -uid "$owner" \) -print -quit 2>/dev/null)"
    if [ -n "$found" ]; then
        echo "$found is owned by neither root nor the owner of $REPO_ROOT/tools"
        return 0
    fi
    found="$(find "$path" ${depth[@]+"${depth[@]}"} ${skip[@]+"${skip[@]}"} \
        \( ! -type l \( -perm -0020 -o -perm -0002 \) \) -print -quit 2>/dev/null)"
    [ -n "$found" ] && echo "$found is group- or world-writable"
    return 0
}

# Prints why the base of the environment $1 cannot be trusted: the interpreter its
# bin/python resolves to and the base's standard library, as the build recorded them in
# papaia-ctl-base (inside the environment, so checked with it), under the same rule.
_ctl_runtime_unsafe_base() {
    local record="$1/papaia-ctl-base" path problem count=0
    if [ ! -f "$record" ]; then
        echo "$record is missing"
        return 0
    fi
    while IFS= read -r path || [ -n "$path" ]; do
        case "$path" in /*) ;; *) continue ;; esac
        count=$((count + 1))
        if [ ! -e "$path" ]; then
            echo "$path (the base) is missing"
            return 0
        fi
        problem="$(_ctl_runtime_unsafe "$path" 2)"
        if [ -n "$problem" ]; then
            echo "$problem"
            return 0
        fi
    done < "$record"
    [ "$count" -gt 0 ] || echo "$record names no base"
    return 0
}

# Prints why the environment the link $1 names cannot run lib.cli for the tools/ directory
# $2; nothing when it can.
_ctl_runtime_problem() {
    local link="$1" tools="$2" dir="${1%/*}" target env problem rc=0
    if [ ! -L "$link" ]; then
        echo "missing ($link)"
        return 0
    fi
    target="$(readlink "$link")"
    if ! [[ "$target" =~ ^[0-9a-f]{64}$ ]] || [ ! -d "$dir/$target" ]; then
        echo "missing ($link points nowhere)"
        return 0
    fi
    env="$dir/$target"
    problem="$(_ctl_runtime_unsafe "$dir" 1)"
    [ -z "$problem" ] && problem="$(_ctl_runtime_unsafe "$link" 1)"
    [ -z "$problem" ] && problem="$(_ctl_runtime_unsafe "$env")"
    [ -z "$problem" ] && problem="$(_ctl_runtime_unsafe_base "$env")"
    if [ -n "$problem" ]; then
        echo "refused: $problem"
        return 0
    fi
    problem="$("$link/bin/python" -I "$REPO_ROOT/tools/lib/ctl_runtime.py" check \
        --tools="$tools" 2>/dev/null)" || rc=$?
    if [ "$rc" -eq 1 ] && [ -n "$problem" ]; then
        echo "$problem"
    elif [ "$rc" -ne 0 ]; then
        echo "unusable: its interpreter $link/bin/python does not run (exit $rc)"
    fi
    return 0
}

# Whether this process runs inside a container (lib/common.py in_container): the management
# panel runs papaia-ctl in its own, against the checkout it mounts from the host.
_ctl_runtime_in_container() {
    [ -e /.dockerenv ] || [ -e /run/.containerenv ]
}

# Whether the environment the link $1 names was built on an interpreter that is not here: its
# bin/python, or a path of its papaia-ctl-base record, does not exist (the same as
# ctl_runtime.built_elsewhere). On the host that is a broken environment; in a container it is
# the host's, whose interpreter lives under another path than the image's.
_ctl_runtime_built_elsewhere() {
    local link="$1" record="$1/papaia-ctl-base" path
    [ -d "$link" ] && [ -f "$record" ] || return 1
    [ -x "$link/bin/python" ] || return 0
    while IFS= read -r path || [ -n "$path" ]; do
        case "$path" in /*) ;; *) continue ;; esac
        [ -e "$path" ] || return 0
    done < "$record"
    return 1
}

# Inside a container whose checkout holds an environment of the host: run lib.cli on the
# interpreter of the container instead (PAPAIA_PYTHON, else the first one on PATH at the
# floor), which carries PyYAML and the kit itself. It runs only after the same checks the
# environment passes (lib/ctl_runtime.py image_problem): the imports of REQUIRED_IMPORTS, and
# the interpreter, its standard library and the packages it imports them from owned by root or
# the owner of tools/ and writable by neither the group nor everyone. Nothing is built, and
# tools/.runtime stays as the host made it.
_ctl_runtime_use_container_python() {
    local base problem rc=0
    find_python || exit 2
    if ! base="$(command -v "$PYTHON_BIN")"; then
        error "$PYTHON_BIN is not an executable interpreter."
        exit 2
    fi
    problem="$("$base" -I "$REPO_ROOT/tools/lib/ctl_runtime.py" check-image \
        --tools="$REPO_ROOT/tools" 2>/dev/null)" || rc=$?
    if [ "$rc" -eq 1 ] && [ -n "$problem" ]; then
        error "The runtime environment of papaia-ctl in $REPO_ROOT/tools/.runtime was built on the host's interpreter, which is not in this container, and the interpreter of the container ($base) is refused: $problem."
        exit 2
    elif [ "$rc" -ne 0 ]; then
        error "The runtime environment of papaia-ctl in $REPO_ROOT/tools/.runtime was built on the host's interpreter, which is not in this container, and the interpreter of the container ($base) does not run it (exit $rc)."
        exit 2
    fi
    # shellcheck disable=SC2034  # consumed by tools/papaia-ctl and the libraries
    PYTHON_BIN="$base"
    if [ "${PAPAIA_CTL_DEBUG:-}" = "1" ]; then
        printf '[debug] runtime environment built elsewhere: lib.cli runs on %s\n' "$base" >&2
    fi
}

# In a container: the environment a container built (tools/.runtime-container) when it fits
# this checkout, else the host's when it runs here, else (it was built on the host's
# interpreter) the container's own interpreter. An environment of the container that is
# missing, built for another runtime.lock or on another image's interpreter is passed over;
# an unsafe one is refused. Nothing is built.
_ctl_runtime_require_in_container() {
    local problem link="$CTL_RUNTIME_CONTAINER_DIR/current"
    if [ -L "$link" ]; then
        problem="$(_ctl_runtime_problem "$link" "$REPO_ROOT/tools")"
        case "$problem" in
            "")
                # shellcheck disable=SC2034  # consumed by tools/papaia-ctl and the libraries
                PYTHON_BIN="$link/bin/python"
                return 0
                ;;
            refused:*)
                if ! _ctl_runtime_built_elsewhere "$link"; then
                    error "The runtime environment of papaia-ctl for containers is $problem; remove $CTL_RUNTIME_CONTAINER_DIR on the host."
                    exit 2
                fi
                ;;
        esac
    fi
    link="$CTL_RUNTIME_DIR/current"
    problem="$(_ctl_runtime_problem "$link" "$REPO_ROOT/tools")"
    if [ -z "$problem" ]; then
        # shellcheck disable=SC2034  # consumed by tools/papaia-ctl and the libraries
        PYTHON_BIN="$link/bin/python"
    elif _ctl_runtime_built_elsewhere "$link"; then
        _ctl_runtime_use_container_python
    else
        error "The runtime environment of papaia-ctl is $problem; run 'papaia-ctl setup' to build it."
        exit 2
    fi
}

# On the host: use tools/.runtime/current, or stop with one line. $1 1 to build it again
# first where a container left it unusable.
_ctl_runtime_require_on_host() {
    local rebuild="${1:-0}" problem link="$CTL_RUNTIME_DIR/current"
    problem="$(_ctl_runtime_problem "$link" "$REPO_ROOT/tools")"
    if [ -n "$problem" ] && [ "$rebuild" = "1" ]; then
        # Looked at again in every case: another command may have built it in the meantime.
        _ctl_runtime_rebuild_on_host || true
        problem="$(_ctl_runtime_problem "$link" "$REPO_ROOT/tools")"
    fi
    if [ -n "$problem" ]; then
        error "The runtime environment of papaia-ctl is $problem; run 'papaia-ctl setup' to build it."
        exit 2
    fi
    # shellcheck disable=SC2034  # consumed by tools/papaia-ctl and the libraries
    PYTHON_BIN="$link/bin/python"
}

# Builds the host's environment again when a container left the host without a usable one
# (ctl_runtime.rebuild_reason, run by the base interpreter; nothing of the old environment
# runs). Returns 1 for every other problem, which only `setup` repairs, and stops when the
# build is due and fails. All output goes to stderr.
_ctl_runtime_rebuild_on_host() {
    local reason ctl="$REPO_ROOT/tools/papaia-ctl" where="$CTL_RUNTIME_DIR"
    find_python 2>/dev/null || return 1
    reason="$("$PYTHON_BIN" -I "$REPO_ROOT/tools/lib/ctl_runtime.py" rebuild-reason \
        --tools="$REPO_ROOT/tools" 2>/dev/null)" || return 1
    [ -n "$reason" ] || return 1
    [ -e "$where" ] || where="$REPO_ROOT/tools"
    if [ ! -w "$where" ]; then
        error "The runtime environment of papaia-ctl has to be built again ($reason), and this account cannot write $where. Run once: sudo $ctl doctor ctl_runtime"
        exit 2
    fi
    warn "The runtime environment of papaia-ctl is built again: $reason."
    if ! _ctl_runtime_build "$REPO_ROOT/tools" 0 >/dev/null; then
        error "The runtime environment of papaia-ctl could not be built again (see above); nothing else was done."
        error "With the package index reachable, run: $ctl doctor ctl_runtime"
        error "Without it, from a directory of the wheels: PIP_NO_INDEX=1 PIP_FIND_LINKS=/path/to/wheels $ctl doctor ctl_runtime"
        exit 2
    fi
}

# Every command but setup, upgrade, rollback and (on a checkout without one) hostnames,
# doctor and restore: use the environment. Only the host's is ever built here, and only
# when a container left it unusable.
ctl_runtime_require() {
    if _ctl_runtime_in_container; then
        _ctl_runtime_require_in_container
    else
        _ctl_runtime_require_on_host 1
    fi
}

# Builds (hash-checked) or reuses the environment of the tools/ directory $1 under this
# checkout's tools/.runtime, in a container under tools/.runtime-container, and prints its
# interpreter. $2 1 to leave `current` alone (the target tree of an upgrade). The base
# interpreter is PAPAIA_PYTHON or the first one on PATH.
_ctl_runtime_build() {
    local tools="$1" no_switch="${2:-0}" base
    local -a flags=(--tools="$tools")
    if _ctl_runtime_in_container; then
        # An upgrade that a release up to 1.15.0 began here left the target's environment in
        # tools/.runtime: it is copied, so its second phase needs no package index.
        flags+=(--runtime="$CTL_RUNTIME_CONTAINER_DIR" --copy-from="$CTL_RUNTIME_DIR")
    else
        flags+=(--runtime="$CTL_RUNTIME_DIR")
    fi
    [ "$no_switch" = "1" ] && flags+=(--no-switch)
    find_python || return 2
    if ! base="$(command -v "$PYTHON_BIN")"; then
        error "$PYTHON_BIN is not an executable interpreter."
        return 2
    fi
    "$base" -I "$REPO_ROOT/tools/lib/ctl_runtime.py" build ${flags[@]+"${flags[@]}"}
}

# setup, upgrade, rollback: build or reuse, switch `current`, then check it like every
# other command does.
ctl_runtime_ensure() {
    local line
    if ! line="$(_ctl_runtime_build "$REPO_ROOT/tools" 0)"; then
        error "The runtime environment of papaia-ctl could not be built (see above); nothing else was done."
        exit 2
    fi
    [ -n "$line" ] || exit 2
    if _ctl_runtime_in_container; then
        _ctl_runtime_require_in_container
    else
        _ctl_runtime_require_on_host
    fi
}

# hostnames, doctor, restore: the commands the README runs before setup (the fresh
# installation) or without one (after the loss of the host). On a checkout that has no
# environment yet they build it exactly as setup does; once there is one they only use it.
ctl_runtime_bootstrap() {
    if [ -L "$CTL_RUNTIME_DIR/current" ] ||
            { _ctl_runtime_in_container && [ -L "$CTL_RUNTIME_CONTAINER_DIR/current" ]; }; then
        ctl_runtime_require
    else
        ctl_runtime_ensure
    fi
}

# The interpreter for lib.cli against another core tree (_py_cli_at), in
# CTL_RUNTIME_AT_PYTHON: that tree's own environment, built (hash-checked) before it is
# first used and kept for this run. A tree without runtime.lock predates the environment
# and gets this checkout's. Not in a subshell: the result is cached in the caller's shell.
_CTL_RUNTIME_AT_ROOT=""
# shellcheck disable=SC2034  # read by _py_cli_at in lib/sh/upgrade.sh
CTL_RUNTIME_AT_PYTHON=""
ctl_runtime_at() {
    local root="$1" python problem
    if [ "$root" = "$REPO_ROOT" ] || [ ! -f "$root/tools/runtime.lock" ]; then
        # shellcheck disable=SC2034  # read by _py_cli_at in lib/sh/upgrade.sh
        CTL_RUNTIME_AT_PYTHON="$PYTHON_BIN"
        return 0
    fi
    [ "$_CTL_RUNTIME_AT_ROOT" = "$root" ] && return 0
    if ! python="$(_ctl_runtime_build "$root/tools" 1)" || [ -z "$python" ]; then
        error "The runtime environment of the core tree $root could not be built (see above)."
        return 2
    fi
    problem="$(_ctl_runtime_unsafe "${python%/bin/python}")"
    [ -z "$problem" ] && problem="$(_ctl_runtime_unsafe_base "${python%/bin/python}")"
    if [ -n "$problem" ]; then
        error "The runtime environment of the core tree $root is refused: $problem."
        return 2
    fi
    _CTL_RUNTIME_AT_ROOT="$root"
    # shellcheck disable=SC2034  # read by _py_cli_at in lib/sh/upgrade.sh
    CTL_RUNTIME_AT_PYTHON="$python"
}

# Which commands build the environment and which only use it. Without a command papaia-ctl
# prints its usage and needs no environment; node-shell runs on a node, which has none
# (lib/node_shell.py needs PyYAML only).
ctl_runtime_preflight() {
    case "${1:-}" in
        ""|help|-h|--help) ;;
        setup|upgrade|rollback) ctl_runtime_ensure ;;
        hostnames|doctor|restore) ctl_runtime_bootstrap ;;
        node-shell)
            find_python || exit 2
            # -P as in the node-shell run itself: a yaml.py in the caller's working
            # directory is not what is probed.
            if ! "$PYTHON_BIN" -P -c 'import yaml' >/dev/null 2>&1; then
                error "Python module 'yaml' (PyYAML) not found for '$PYTHON_BIN' on this node:"
                error "  Debian/Ubuntu: sudo apt-get install -y python3-yaml"
                exit 2
            fi
            ;;
        *) ctl_runtime_require ;;
    esac
}

# git refuses a repository that belongs to another user ("detected dubious ownership"), and
# every git call of papaia-ctl then reads as if there were no checkout: root running it from
# an operator's clone, or the management panel's container, which runs as the UID setup was
# run with. So the checkout is named safe.directory for this process and every child
# (lib.cli, the target release an upgrade hands over to) when it and its .git belong to root
# or to the owner of tools/: the owners _ctl_runtime_unsafe accepts, who can already change
# what papaia-ctl runs. A .git of anyone else, or a .git file (a linked worktree, whose
# repository lives elsewhere), is left to git's own check. The entry goes into the command
# scope (GIT_CONFIG_COUNT), one of the scopes git reads safe.directory from, after any
# entries the caller set.
ctl_trust_checkout() {
    local count="${GIT_CONFIG_COUNT:-0}" root owner path uid
    [[ "$count" =~ ^[0-9]{1,4}$ ]] || return 0
    if [ ! -d "$REPO_ROOT/.git" ] || [ -L "$REPO_ROOT/.git" ]; then
        return 0
    fi
    root="$(cd "$REPO_ROOT" && pwd -P)" || return 0
    owner="$(_ctl_runtime_uid "$root/tools")" || return 0
    for path in "$root" "$root/.git"; do
        uid="$(_ctl_runtime_uid "$path")" || return 0
        [ "$uid" = "0" ] || [ "$uid" = "$owner" ] || return 0
    done
    count=$((10#$count))
    export "GIT_CONFIG_KEY_$count=safe.directory" "GIT_CONFIG_VALUE_$count=$root"
    export GIT_CONFIG_COUNT=$((count + 1))
}

"""Env-tree I/O: discovery, seeding, persistence, and version stamping.

The "env tree" is a dict mapping a service's directory (relative to `src/`,
POSIX-style, "" for the repo-root `src/.env`) to that service's flat
key/value dict. Using (dir, key) pairs rather than one flat global dict is
required because a few key names (e.g. LITELLM_API_KEY) are reused, with
independent meaning, across more than one service's .env file.

See docs/configuration.md for the user-facing description of the algorithms
built on top of this tree (secret stickiness lives in secrets.py, hostname
derivation in resolve.py).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from . import common

EnvTree = dict[str, dict[str, str]]

# The addresses setup derives from the app host and then keeps. The template fills them
# with host.docker.internal, which looks like a choice and is none.
_DERIVED_ADDRESSES = (
    ("", "AUTH_HOST"),
    ("", "LITELLM_PUBLIC_URL"),
    ("", "LOCALAI_PUBLIC_URL"),
    ("", "MANAGER_PUBLIC_URL"),
    ("", "NPM_ADMIN_HOST"),
    ("ai/librechat", "DOMAIN_SERVER"),
)
# What setup decides. A value that differs from the template is a choice, also in a root
# .env no setup has written.
_SETUP_CHOICES = (
    *_DERIVED_ADDRESSES,
    ("", "PAPAIA_HOST"),
    ("", "AUTH_PROVIDER"),
    ("", "OIDC_ISSUER"),
    ("", "QDRANT_PUBLIC_URL"),
    ("", "COMPOSE_PROFILES"),
    ("", "LOCALAI_IMAGE_VARIANT"),
)
# Values the core owns, whatever a bundle holds: setup writes them with every tree and
# start sets them in the bundle before it copies the bundle into the checkout. An
# installation keeps every other value it has, so a changed template alone would not
# reach one set up before. LibreChat signs people in through the identity provider
# only: no local accounts, no sign-up with an e-mail address and a password.
FIXED_VALUES: dict[str, dict[str, str]] = {
    "ai/librechat": {
        "ALLOW_EMAIL_LOGIN": "false",
        "ALLOW_REGISTRATION": "false",
        "ALLOW_UNVERIFIED_EMAIL_LOGIN": "false",
    },
}


def discover_env_examples(repo_root: Path) -> dict[str, Path]:
    """Map every service directory (relative to src/, "" = root) to its
    .env.example file."""
    src = repo_root / "src"
    result: dict[str, Path] = {}
    for example in sorted(src.rglob(".env.example")):
        rel_dir = example.parent.relative_to(src).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        result[rel_dir] = example
    return result


def load_seed_tree(repo_root: Path) -> EnvTree:
    """Build the env tree from every shipped .env.example."""
    tree: EnvTree = {}
    for rel_dir, example_path in discover_env_examples(repo_root).items():
        tree[rel_dir] = common.parse_env_file(example_path)
    return tree


def load_config_dir_tree(config_dir: Path, repo_root: Path) -> EnvTree:
    """Load the current state of the config dir's .env files, falling back
    to the shipped seed for any directory not yet materialized there."""
    seed = load_seed_tree(repo_root)
    tree: EnvTree = {}
    for rel_dir in seed:
        target = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        if target.is_file():
            tree[rel_dir] = common.parse_env_file(target)
        else:
            tree[rel_dir] = dict(seed[rel_dir])
    return tree


def load_setup_tree(
    config_dir: Path, repo_root: Path, *, auth_provider: str | None = None
) -> tuple[EnvTree, bool]:
    """The tree `setup` starts from, and whether it holds a configuration to keep.

    A root .env that a setup wrote (PAPAIA_VERSION) is taken as it is. In any other one an
    address with the template's value was never chosen, so setup derives it:

    - With one of _SETUP_CHOICES set to something else, it is a configuration to keep,
      less those template addresses, and the keys it lacks come from the template. Only
      those addresses setup derives again: none with a stored external_oidc, and not
      AUTH_HOST when this run switches to it (`auth_provider`).
    - Without, it is still a first setup: a root .env prepared with, say, only
      PAPAIA_WORKSPACE_DIR (what the native LocalAI refusal advises), or the template an
      older release left behind when it refused a first setup. Its values are kept and the
      keys it lacks come from the template."""
    tree = load_config_dir_tree(config_dir, repo_root)
    if not (config_dir / ".env").is_file():
        return tree, False
    root = tree.get("", {})
    if root.get("PAPAIA_VERSION"):
        return tree, True
    seed = load_seed_tree(repo_root)

    def chosen(rel_dir: str, key: str) -> bool:
        value = tree.get(rel_dir, {}).get(key, "")
        return bool(value) and value != seed.get(rel_dir, {}).get(key, "")

    # The keys it lacks come from the template in both cases, as the write would add them
    # anyway: what setup derives from them (the proxy provider and with it the host names)
    # must not differ from a first setup's only because a key is missing.
    tree[""] = {**seed.get("", {}), **root}
    if not any(chosen(*choice) for choice in _SETUP_CHOICES):
        return tree, False
    if root.get("AUTH_PROVIDER") != "external_oidc":
        for rel_dir, key in _DERIVED_ADDRESSES:
            if key == "AUTH_HOST" and auth_provider == "external_oidc":
                continue
            if not chosen(rel_dir, key):
                tree.setdefault(rel_dir, {})[key] = ""
    return tree, True


def init(
    config_dir: Path,
    repo_root: Path,
    *,
    env_name: str = "papaia",
    force: bool = False,
    env_files: bool = True,
) -> None:
    """Create and seed $PAPAIA_CONFIG_DIR. Does not generate secrets or
    touch src/**/.env -- purely seeds the config dir from shipped defaults.

    env_files=False creates only the directories and deployment.yaml. `setup` writes the
    .env files itself, resolved: a template root .env must never be on disk, not even for
    a moment."""
    common.ensure_dir(config_dir / "overlay")
    common.ensure_dir(config_dir / "overrides")
    common.ensure_dir(config_dir / "overrides" / "addons")
    common.ensure_dir(config_dir / "certs")
    # Certificates only, mounted into services that run as accounts of their own.
    common.share_dir(config_dir / "certs")
    common.ensure_dir(config_dir / "infra" / "nginx" / "nginx-data")
    common.ensure_dir(config_dir / "infra" / "nginx" / "nginx-letsencrypt")
    # Bind mounts of the rag profile's ingester. Created here, as the user
    # running setup, because Docker would create a missing bind source as root
    # and the ingester runs as UID:GID.
    common.ensure_dir(config_dir / "ai" / "rag" / "catalog")
    common.ensure_dir(config_dir / "ai" / "rag" / "documents")

    seed = load_seed_tree(repo_root) if env_files else {}
    for rel_dir, values in seed.items():
        target = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        if target.is_file() and not force:
            continue
        common.write_env_text(target, _render_env_lines(values))

    deployment_path = config_dir / "deployment.yaml"
    if not deployment_path.is_file() or force:
        # Local import: deployment.seed() resolves the platform version via
        # this module, so a top-level import would be circular.
        from . import deployment

        deployment.seed(deployment_path, repo_root, env_name)


def _render_env_lines(values: dict[str, str]) -> str:
    return "\n".join(f"{k}={v}" for k, v in values.items()) + "\n"


def resolve_platform_version(repo_root: Path) -> str:
    """Platform version, in order of trust: the VERSION file (single source
    of truth -- static so it also works from a tarball without .git),
    CHANGELOG.md's first `## [x.y.z]` header (checkouts predating VERSION),
    then "0.0.0-dev" (e.g. a branch whose only section is [Unreleased])."""
    version_file = repo_root / "VERSION"
    if version_file.is_file():
        text = version_file.read_text(encoding="utf-8").strip()
        if re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", text):
            return text
    changelog = repo_root / "CHANGELOG.md"
    if not changelog.is_file():
        return "0.0.0-dev"
    match = re.search(
        r"^## \[(\d+\.\d+\.\d+)\]", changelog.read_text(encoding="utf-8"), re.MULTILINE
    )
    return match.group(1) if match else "0.0.0-dev"


def stamp_platform_version(tree: EnvTree, repo_root: Path) -> EnvTree:
    """Populate the root .env's PAPAIA_VERSION (a blank, "do not edit"
    placeholder in src/.env.example) with the resolved platform version, so
    it always reflects the checkout setup last ran against."""
    tree.setdefault("", {})["PAPAIA_VERSION"] = resolve_platform_version(repo_root)
    return tree


def stamp_config_dir(tree: EnvTree, config_dir: Path) -> EnvTree:
    """Populate the root .env's PAPAIA_CONFIG_DIR with the actually-resolved
    config directory, so docker compose's ${PAPAIA_CONFIG_DIR} bind mounts
    resolve to the same place render_core just wrote to, instead of the
    placeholder shipped in src/.env.example. PAPAIA_PKI_DIR, the directory of the platform
    PKI (tools/lib/pki.py), hangs off it and is named for the modules that mount from it."""
    root = tree.setdefault("", {})
    root["PAPAIA_CONFIG_DIR"] = str(config_dir)
    root["PAPAIA_PKI_DIR"] = str(config_dir / "pki")
    return tree


# The placeholder shipped in src/.env.example -- treated as "not customised"
# so it is overwritten by the derived path rather than kept sticky.
_WORKSPACE_DIR_PLACEHOLDER = "/srv/papaia/workspace"


def stamp_workspace_dir(tree: EnvTree, repo_root: Path) -> EnvTree:
    """Populate the root .env's PAPAIA_WORKSPACE_DIR with the parent of this
    checkout, so the optional papaia-manager's path-parity holds automatically.

    The manager mounts ${PAPAIA_WORKSPACE_DIR} at the same path inside its
    container and imports lib.* from ${PAPAIA_WORKSPACE_DIR}/papaia/tools (and
    reads ${PAPAIA_WORKSPACE_DIR}/papaia/VERSION), so the workspace dir must be
    the directory that *contains* this `papaia` checkout. Deriving it from
    repo_root removes a hand-editing step that otherwise silently breaks addon
    operations.

    The derivation only applies when the checkout is named `papaia` (the
    manager's hard-coded subpath); an operator who renamed the checkout, or
    who set a real non-placeholder value by hand, keeps their value."""
    root = tree.setdefault("", {})
    current = root.get("PAPAIA_WORKSPACE_DIR", "")
    if current and current != _WORKSPACE_DIR_PLACEHOLDER:
        return tree  # operator-customised -- leave it sticky
    # Resolve first so a relative repo_root (e.g. "..") yields a real basename.
    resolved = repo_root.resolve()
    if resolved.name == "papaia":
        root["PAPAIA_WORKSPACE_DIR"] = str(resolved.parent)
    return tree


def workspace_dir_warning(tree: EnvTree, repo_root: Path) -> str | None:
    """The warning of `setup` when PAPAIA_WORKSPACE_DIR is still the shipped placeholder, or
    empty, after stamp_workspace_dir: the checkout's directory is not named `papaia`, so no
    parent could be derived, and the manager and the default backup target would follow the
    placeholder without a word. None once a real value is in place."""
    current = tree.get("", {}).get("PAPAIA_WORKSPACE_DIR", "")
    if current and current != _WORKSPACE_DIR_PLACEHOLDER:
        return None
    return (
        f"PAPAIA_WORKSPACE_DIR stays {current or 'empty'}: setup derives it only for a checkout"
        f" in a directory named 'papaia', and this one is named '{repo_root.resolve().name}'."
        " papaia-manager will not find the checkout, and the default backup target (without"
        " --backup-dir) follows this value. Clone into a directory named 'papaia', or set"
        " PAPAIA_WORKSPACE_DIR in the root .env to a directory whose entry 'papaia' is this"
        " checkout (README, papaia-manager, \"Host requirements\")."
    )


# The placeholder shipped in src/.env.example -- treated as "not customised"
# so it is overwritten by the derived path rather than kept sticky.
_BACKUP_DIR_PLACEHOLDER = "/srv/papaia/backup"


def stamp_backup_dir(
    tree: EnvTree, *, override: str | None = None, configured: bool = False
) -> EnvTree:
    """Populate the root .env's PAPAIA_BACKUP_DIR -- the default target of
    `papaia-ctl backup` -- from `setup --backup-dir=PATH`, or derive it as
    <PAPAIA_WORKSPACE_DIR>/backup.

    Precedence: an explicit --backup-dir always wins; otherwise a real value
    already in the tree is kept (sticky, like stamp_workspace_dir), and only
    the shipped placeholder or an empty value is replaced by the derived path.

    `configured` says that an earlier setup wrote the root .env (it holds PAPAIA_VERSION):
    every value in it was stamped or chosen then, so a non-empty one is kept even when it
    equals the placeholder. An operator who passed `--backup-dir=/srv/papaia/backup` chose
    that path, and the next setup without the flag must not move it below the workspace.

    This lives here rather than in resolve.py because the derived default hangs
    off the *stamped* PAPAIA_WORKSPACE_DIR, which is only final after every
    resolve_* pass has run -- so it must be called after stamp_workspace_dir.
    Keeping both halves of one variable in one function avoids splitting its
    ownership across two modules."""
    root = tree.setdefault("", {})
    if override:
        root["PAPAIA_BACKUP_DIR"] = override
        return tree
    current = root.get("PAPAIA_BACKUP_DIR", "")
    if current and (configured or current != _BACKUP_DIR_PLACEHOLDER):
        return tree  # chosen or stamped by an earlier setup -- leave it sticky
    workspace = root.get("PAPAIA_WORKSPACE_DIR", "")
    if workspace:
        root["PAPAIA_BACKUP_DIR"] = f"{workspace.rstrip('/')}/backup"
    return tree


# The placeholder shipped in src/.env.example -- treated as "not customised"
# so it is overwritten by the detected socket GID rather than kept sticky.
_DOCKER_GID_PLACEHOLDER = "999"
_DOCKER_SOCKET = "/var/run/docker.sock"
# Docker Desktop hands containers a socket owned by root:root, whatever the host path says.
_DOCKER_DESKTOP_SOCKET_GID = "0"


def _is_docker_desktop() -> bool:
    """True when the local docker CLI talks to Docker Desktop."""
    if shutil.which("docker") is None:
        return False
    try:
        done = subprocess.run(
            ["docker", "info", "--format", "{{.OperatingSystem}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.strip() == "Docker Desktop"


def stamp_docker_gid(tree: EnvTree, *, socket_path: str = _DOCKER_SOCKET) -> EnvTree:
    """Populate the root .env's DOCKER_GID with the GID that actually owns the
    Docker socket on this host, so the optional papaia-manager's non-root 'app'
    user can reach the Docker API without a hand-editing step.

    The manager joins this GID via `group_add`; a wrong value makes every
    docker.sock access inside the container fail with EACCES. The owning GID
    varies by host and context -- e.g. 999 on a stock Linux `docker` group,
    but 1001 under Docker Desktop's WSL2 integration -- so it cannot be a fixed
    shipped default, and a bare reseed (uninstall --clean-up + setup) would
    otherwise silently restore the wrong placeholder.

    Sticky, like stamp_workspace_dir: an operator who set a real, non-placeholder
    value by hand keeps it. The placeholder shipped in .env.example, or an empty
    value, is replaced by the detected socket GID. If the socket cannot be
    stat'd (setup run on a host without a local Docker socket, e.g. a remote
    daemon), the current value is left untouched.

    On macOS the host path is not the socket the containers see: under Docker
    Desktop that one is owned by GID 0, which is stamped instead. Any other
    macOS engine leaves the current value untouched."""
    root = tree.setdefault("", {})
    current = root.get("DOCKER_GID", "")
    if current and current != _DOCKER_GID_PLACEHOLDER:
        return tree  # operator-customised -- leave it sticky
    if sys.platform == "darwin":
        # Docker Desktop: the host path is a symlink to ~/.docker/run/docker.sock, owned
        # by the user's group, not the socket the containers see inside Docker's VM.
        if _is_docker_desktop():
            root["DOCKER_GID"] = _DOCKER_DESKTOP_SOCKET_GID
        return tree
    try:
        gid = os.stat(socket_path).st_gid
    except OSError:
        return tree  # no local socket to probe -- keep the existing value
    root["DOCKER_GID"] = str(gid)
    return tree


# Placeholders shipped in src/.env.example — overwritten on every setup run
# with the IDs of the user who ran setup, keeping them sticky thereafter.
_HOST_UID_PLACEHOLDER = "1000"
_HOST_GID_PLACEHOLDER = "1000"


def stamp_host_uid_gid(tree: EnvTree) -> EnvTree:
    """Populate the root .env's UID/GID with the IDs of the user running
    setup, so papaia-manager runs as the same identity that owns the
    bind-mounted host directories (PAPAIA_CONFIG_DIR, PAPAIA_WORKSPACE_DIR).

    Sticky like stamp_docker_gid: a non-placeholder value set by hand is
    kept.  The shipped placeholder (UID=1000, GID=1000) is replaced with the
    detected IDs on every setup run so re-running after a user change stays
    correct.  No-op on Windows — Docker Desktop remaps bind-mount ownership
    transparently, so UID/GID have no effect there."""
    root = tree.setdefault("", {})
    try:
        uid = str(os.getuid())
        gid = str(os.getgid())
    except AttributeError:
        return tree  # Windows — not applicable

    current_uid = root.get("UID", "")
    if not current_uid or current_uid == _HOST_UID_PLACEHOLDER:
        root["UID"] = uid

    current_gid = root.get("GID", "")
    if not current_gid or current_gid == _HOST_GID_PLACEHOLDER:
        root["GID"] = gid

    return tree


# ─────────────────────────────────────────────────────────────────────────
# Run summary
# ─────────────────────────────────────────────────────────────────────────


def write_run_summary(config_dir: Path, tree: EnvTree, *, fresh_init: bool, force: bool) -> None:
    root = tree.get("", {})
    summary = {
        "papaia_version": root.get("PAPAIA_VERSION", ""),
        "deployed_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "config_dir": str(config_dir),
        "env": root.get("COMPOSE_PROJECT_NAME", "papaia"),
        "app_host": root.get("PAPAIA_HOST", ""),
        "auth_host": root.get("AUTH_HOST", ""),
        "auth_provider": root.get("AUTH_PROVIDER", "internal_keycloak"),
        "reverse_proxy_provider": root.get("REVERSE_PROXY_PROVIDER", "internal_nginx"),
        "external_reverse_proxy": "nginx" not in root.get("COMPOSE_PROFILES", "").split(","),
        "fresh_init": fresh_init,
        "force": force,
    }
    common.atomic_write(
        config_dir / "deployed.lock", json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )


# ─────────────────────────────────────────────────────────────────────────
# Persistence: write the tree to both $PAPAIA_CONFIG_DIR and src/**/.env
# ─────────────────────────────────────────────────────────────────────────


def persist_tree(
    tree: EnvTree,
    config_dir: Path,
    repo_root: Path,
    *,
    before_root: Callable[[], None] | None = None,
) -> None:
    """Write the tree, the root .env last: it is what makes the config dir a configured
    installation. `before_root` runs right before it, for what belongs to the same step."""
    seed = load_seed_tree(repo_root)
    for rel_dir in sorted(tree, key=lambda name: name == ""):
        if rel_dir == "" and before_root is not None:
            before_root()
        values = {**tree[rel_dir], **FIXED_VALUES.get(rel_dir, {})}
        template = seed.get(rel_dir)
        template_path = (
            (repo_root / "src" / rel_dir / ".env.example")
            if rel_dir
            else (repo_root / "src" / ".env.example")
        )
        config_target = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        repo_target = (
            repo_root / "src" / rel_dir / ".env" if rel_dir else repo_root / "src" / ".env"
        )
        if template is None:
            continue
        common.write_env_file(
            config_target, values, template_path=template_path if template_path.is_file() else None
        )
        common.write_env_file(
            repo_target, values, template_path=template_path if template_path.is_file() else None
        )


_NEW_KEYS_BANNER = "# --- Added by papaia-ctl during release upgrade ---"


def _example_comment_blocks(example_path: Path) -> dict[str, list[str]]:
    """Map each key of an .env.example to the comment lines directly above it."""
    blocks: dict[str, list[str]] = {}
    pending: list[str] = []
    for raw_line in example_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            pending.append(raw_line)
            continue
        if stripped and "=" in stripped:
            blocks[stripped.partition("=")[0].strip()] = pending
        pending = []
    return blocks


def sync_new_env_keys(config_dir: Path, repo_root: Path) -> dict[str, list[str]]:
    """Append every variable the shipped .env.example files carry and the bundle
    .env lacks to that bundle .env. Returns {service dir: [added keys]}.

    A checkout moved to a newer release by anything other than `upgrade` (git
    pull, a branch switch) would otherwise start with the new variables absent:
    only `setup` adds them, and `start` merely copies the bundle. Strictly
    additive -- an existing key is never touched and the file is appended to,
    not rewritten, so operator edits and comments survive; a second run finds
    nothing to add and writes nothing."""
    # Local imports: both modules import this one at module level.
    from . import resolve, secrets

    seed = load_seed_tree(repo_root)
    bundles: dict[str, dict[str, str]] = {}
    for rel_dir in seed:
        bundle_env = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        if bundle_env.is_file():
            bundles[rel_dir] = common.parse_env_file(bundle_env)

    external_oidc = bundles.get("", {}).get("AUTH_PROVIDER") == "external_oidc"
    # A renamed key's destination is filled by `setup` from the old key's value;
    # a shipped default here would win over that value.
    pending_renames = {
        new for old, new in resolve._RENAMED_KEYS.items() if old[1] in bundles.get(old[0], {})
    }

    missing: dict[str, list[str]] = {}
    for rel_dir, seed_values in seed.items():
        if rel_dir not in bundles or (external_oidc and rel_dir == "infra/keycloak"):
            continue
        keys = [
            key
            for key in seed_values
            if key not in bundles[rel_dir] and (rel_dir, key) not in pending_renames
        ]
        if keys:
            missing[rel_dir] = keys
    if not missing:
        return {}

    # Reuse the setup pass for the secrets: a tree holding only the new keys
    # (plus the canonical values they alias) gets GENERATE_ placeholders filled
    # and shared secrets fanned out, without touching any existing value.
    seed_new: EnvTree = {d: {k: seed[d][k] for k in keys} for d, keys in missing.items()}
    new_tree: EnvTree = {d: dict(values) for d, values in seed_new.items()}
    missing_pairs = {(d, k) for d, keys in missing.items() for k in keys}
    for (canon_dir, canon_key), aliases in secrets.SECRET_ALIASES.items():
        if canon_key in bundles.get(canon_dir, {}) and missing_pairs.intersection(aliases):
            new_tree.setdefault(canon_dir, {})[canon_key] = bundles[canon_dir][canon_key]
    secrets.generate_missing_secrets(
        new_tree, seed_new, auth_provider="external_oidc" if external_oidc else None
    )

    for rel_dir, keys in missing.items():
        src = repo_root / "src"
        example = src / rel_dir / ".env.example" if rel_dir else src / ".env.example"
        comments = _example_comment_blocks(example)
        bundle_env = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        text = bundle_env.read_text(encoding="utf-8")
        head = text if text.endswith("\n") or not text else text + "\n"
        block = [""] if head.strip() else []
        if _NEW_KEYS_BANNER not in text:
            block.append(_NEW_KEYS_BANNER)
        for key in keys:
            block.extend(comments.get(key, []))
            block.append(f"{key}={new_tree[rel_dir][key]}")
        common.write_env_text(bundle_env, head + "\n".join(block) + "\n")
    return missing


def hold_fixed_values(bundle_env: Path, fixed: dict[str, str]) -> None:
    """Set the values the core owns (FIXED_VALUES) in one bundle .env: a line with
    another value is rewritten, a missing key is appended, every other line stays as it
    is. Writes nothing when the bundle is missing or already holds them."""
    if not fixed or not bundle_env.is_file():
        return
    current = common.parse_env_file(bundle_env)
    if all(current.get(key) == value for key, value in fixed.items()):
        return
    common.write_env_file(bundle_env, fixed)


def materialize_core_env(config_dir: Path, repo_root: Path) -> None:
    """Copy each core .env from the config bundle into the checkout before compose up.

    Mirrors addons.materialize_addon_env for the core stack: the config
    bundle in config_dir is the single source of truth; the checkout copies
    under repo_root/src/ are derived and must be refreshed before every
    start so that a git-clean checkout or a manually deleted src/.env never
    causes a silent stale-env start. The values the core owns (FIXED_VALUES)
    are set in the bundle first.
    """
    seed = load_seed_tree(repo_root)
    for rel_dir in seed:
        bundle_env = config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env"
        hold_fixed_values(bundle_env, FIXED_VALUES.get(rel_dir, {}))
        common.restrict_env_file(bundle_env)
        checkout_env = (
            repo_root / "src" / rel_dir / ".env" if rel_dir else repo_root / "src" / ".env"
        )
        if bundle_env.is_file():
            checkout_env.parent.mkdir(parents=True, exist_ok=True)
            common.copy_env_file(bundle_env, checkout_env)

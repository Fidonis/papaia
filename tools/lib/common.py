"""Shared helpers for the papaia-ctl Python library.

Env-file parsing/writing, secret-marker detection, and secret generation. Pure
functions wherever feasible so the rest of tools/lib stays unit-testable
without mocking the filesystem.

Which keys get a generated value is declared by the shipped .env.example, not
guessed from the key name: any value carrying the GENERATE_ marker (e.g.
CREDS_IV=GENERATE_CREDS_IV) is filled in. This keeps the intent visible in the
template and avoids both missing an unconventionally-named secret and
clobbering a literal value that merely happens to sit under a *_KEY name.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import os
import secrets
import shutil
import stat
import tempfile
import time
from pathlib import Path

# Exact-key overrides for secrets whose consuming service requires a precise
# byte length, where the generic 24-byte hex default would be wrong:
#   - oauth2-proxy cookie secrets must be exactly 32 raw bytes (AES-256).
#   - LibreChat's CREDS_KEY/CREDS_IV are AES-256-CBC key/IV pairs and must be
#     exactly 32 and 16 raw bytes respectively, or LibreChat refuses to start.
_EXACT_GENERATORS: dict[str, callable[[], str]] = {}


def _register_exact(key: str):
    def deco(fn):
        _EXACT_GENERATORS[key] = fn
        return fn

    return deco


@_register_exact("CREDS_KEY")
def _gen_creds_key() -> str:
    return secrets.token_hex(32)  # 64 hex chars = 32 bytes


@_register_exact("CREDS_IV")
def _gen_creds_iv() -> str:
    return secrets.token_hex(16)  # 32 hex chars = 16 bytes


def marks_generated_secret(value: str) -> bool:
    """Whether a .env.example value is marked for secret generation, per the
    shipped GENERATE_ convention (e.g. CREDS_IV=GENERATE_CREDS_IV). This is the
    single source of truth for *which* keys get a generated value."""
    return value.startswith("GENERATE_")


def is_placeholder(value: str) -> bool:
    """Whether a .env value is an unfilled placeholder, per the shipped
    GENERATE_* convention (or simply empty)."""
    return value == "" or value.startswith("GENERATE_")


def generate_secret(key: str) -> str:
    """Generate a value for the given secret-shaped key.

    Dispatch order:
      1. Exact-key overrides (CREDS_KEY, CREDS_IV) for keys with a strict
         required byte length.
      2. Suffix match on *_COOKIE_SECRET — must be exactly 32 raw bytes,
         base64-encoded (oauth2-proxy's documented requirement).
      3. Default — 24 raw bytes, hex-encoded (matches the README's existing
         manual instruction `openssl rand -hex 24` byte-for-byte).
    """
    if key in _EXACT_GENERATORS:
        return _EXACT_GENERATORS[key]()
    if key.endswith("_COOKIE_SECRET"):
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    return secrets.token_hex(24)


# On a node of a distributed installation, COMPOSE_PROFILES names what runs on that node
# and this key names the profiles of the whole installation (see lib/topology.py). A
# single-node .env never carries it.
ACTIVE_MODULES_KEY = "PAPAIA_ACTIVE_MODULES"


def cluster_profiles(root_env: dict[str, str]) -> set[str]:
    """The Compose profiles switched on for the whole installation.

    For what is decided once for all nodes (realm clients, proxy hosts, whether the mail
    relay exists), not for what starts on this host: that is COMPOSE_PROFILES."""
    raw = root_env.get(ACTIVE_MODULES_KEY)
    if raw is None:
        raw = root_env.get("COMPOSE_PROFILES", "")
    return {p.strip() for p in raw.split(",") if p.strip()}


def tristate(value: str | None) -> bool | None:
    """An on/off switch of the command line (choices "true"/"false", None when not given)
    as the bool it decides, None when not given. The one reading of such a switch, for
    `setup` and the question round alike."""
    if value is None:
        return None
    return value == "true"


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a .env-style file into a flat dict. Blank lines, comments, and
    malformed lines are silently skipped."""
    if not path.is_file():
        return {}
    return parse_env_text(path.read_text(encoding="utf-8"))


def parse_env_text(text: str) -> dict[str, str]:
    """parse_env_file for the text of such a file."""
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if (value.startswith('"') and value.endswith('"')) or (
            value.startswith("'") and value.endswith("'")
        ):
            value = value[1:-1]
        if key:
            result[key] = value
    return result


def write_env_file(
    path: Path, values: dict[str, str], *, template_path: Path | None = None
) -> None:
    """Write a .env file, preserving comments/blank lines/ordering from
    `template_path` (or the existing file at `path` if no template is given)
    and only rewriting the value portion of lines whose key changed. Keys
    present in `values` but absent from the template are appended at the
    end under a generated-by-papaia-ctl banner.

    This preserves byte-identical output for unchanged keys across repeated
    runs, which is what makes render/setup idempotent at the file level.
    """
    source = template_path if template_path is not None and template_path.is_file() else path
    existing_lines: list[str] = []
    if source.is_file():
        existing_lines = source.read_text(encoding="utf-8").splitlines()

    seen_keys: set[str] = set()
    out_lines: list[str] = []
    for raw_line in existing_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            out_lines.append(raw_line)
            continue
        key, _, _old_value = stripped.partition("=")
        key = key.strip()
        if key in values:
            out_lines.append(f"{key}={values[key]}")
            seen_keys.add(key)
        else:
            # Key from the template that we don't have a value for (e.g. an
            # optional, commented-out var) — keep the line as shipped.
            out_lines.append(raw_line)

    missing = [k for k in values if k not in seen_keys]
    if missing:
        if out_lines and out_lines[-1].strip() != "":
            out_lines.append("")
        out_lines.append("# --- Generated by papaia-ctl (not present in the shipped template) ---")
        for key in missing:
            out_lines.append(f"{key}={values[key]}")

    write_env_text(path, "\n".join(out_lines) + "\n")


# An `.env` file holds secrets. papaia-ctl, papaia-manager (as the account that owns the
# configuration directory) and Compose read it; a container gets its values as environment.
ENV_FILE_MODE = 0o600


def write_env_text(path: Path, content: str) -> None:
    """atomic_write for an `.env` file: only its owner may read it.

    A run as root (`sudo papaia-ctl start`) leaves the file with the account that had it, a
    new one or one of root with the owner of its folder: papaia-manager and the next run
    without sudo read it as that account. The temp file is always a new one, never a link
    someone left there."""
    ensure_owned_dir(path.parent)
    owner = _env_owner(path)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.unlink(missing_ok=True)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, ENV_FILE_MODE)
    with os.fdopen(fd, "wb") as handle:
        if owner is not None:
            os.fchown(handle.fileno(), *owner)
        handle.write(content.encode("utf-8"))
    if path.is_dir():
        shutil.rmtree(path)
    os.replace(tmp_path, path)


def _env_owner(path: Path) -> tuple[int, int] | None:
    """The account a root run hands an `.env` file to; None for every other run."""
    if os.name == "nt" or os.geteuid() != 0:
        return None
    st = os.stat(path.parent)
    if path.is_file() and not path.is_symlink() and os.stat(path).st_uid != 0:
        st = os.stat(path)
    return st.st_uid, st.st_gid


def ensure_owned_dir(path: Path) -> None:
    """ensure_dir; a root run hands a folder it makes to the owner of the one it makes it in."""
    made = [folder for folder in (path, *path.parents) if not folder.exists()]
    ensure_dir(path)
    if made and os.name != "nt" and os.geteuid() == 0:
        st = os.stat(made[-1].parent)
        for folder in made:
            os.chown(folder, st.st_uid, st.st_gid, follow_symlinks=False)


def copy_env_file(source: Path, target: Path) -> None:
    """Copy an `.env` file over `target`, readable by the owner only. An existing target is
    written in place: a container that mounts the single file keeps seeing it."""
    if not target.is_file():
        write_env_text(target, source.read_text(encoding="utf-8"))
        return
    restrict_env_file(target)
    shutil.copyfile(source, target)


def restrict_env_file(path: Path) -> None:
    """Take from group and others what an earlier release gave them on an `.env` file. One
    that a root run left behind becomes a file of the folder's owner."""
    if not restrict(path, ENV_FILE_MODE):
        with contextlib.suppress(PermissionError):
            write_env_text(path, path.read_bytes().decode("utf-8"))


def restrict(path: Path, mode: int) -> bool:
    """Take every right beyond `mode` from a file or folder; none is added. A root run hands
    what belongs to root to the owner of the folder it is in. A link and a file with a second
    name are left alone. Returns False when it belongs to another account."""
    if os.name == "nt":
        return True
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except PermissionError:
        return False
    except OSError:
        return True
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
            return True
        folder = os.stat(path.parent)
        if os.geteuid() == 0 and st.st_uid == 0 and folder.st_uid != 0:
            os.fchown(fd, folder.st_uid, folder.st_gid)
        if stat.S_IMODE(st.st_mode) & ~mode:
            os.fchmod(fd, stat.S_IMODE(st.st_mode) & mode)
        return True
    except PermissionError:
        return False
    finally:
        os.close(fd)


def ensure_dir(path: Path) -> None:
    """Path.mkdir(parents=True, exist_ok=True), hardened against a transient
    race observed on WSL2's /mnt/c (DrvFs) mounts: the metadata cache can
    momentarily report a just-created directory as both "already exists"
    (FileExistsError from the mkdir syscall) and "not a directory" (the
    is_dir() check pathlib's own exist_ok handling uses), which makes
    Path.mkdir(parents=True, exist_ok=True) spuriously raise. A brief
    settle-and-retry clears it; a real conflict (e.g. a file occupying the
    path) still raises."""
    last_exc: OSError | None = None
    for attempt in range(5):
        try:
            path.mkdir(parents=True, exist_ok=True)
            return
        except FileExistsError as exc:
            last_exc = exc
            if path.is_dir():
                return
            time.sleep(0.05 * (attempt + 1))
    raise last_exc


def in_container() -> bool:
    """Whether this process runs inside a container. `papaia-manager` runs `papaia-ctl`
    and `doctor` in its own: there `localhost` is the container and the host's driver
    tools, device nodes and `timedatectl` are not visible."""
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def resolve_no_loop(path: Path) -> Path:
    """`path.resolve()`, and an OSError (ELOOP) where a loop of symbolic links lies on the way.
    `Path.resolve()` raised a RuntimeError for a loop up to Python 3.12 and leaves it as it is
    from 3.13 on; a check that depends on the refusal must not depend on the version."""
    try:
        resolved = Path(path).resolve()
    except RuntimeError as exc:  # Python up to 3.12
        raise OSError(errno.ELOOP, "too many levels of symbolic links", str(path)) from exc
    try:
        os.path.realpath(path, strict=True)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise
        # A missing file is no loop: `resolve()` does not need it to exist.
    return resolved


def atomic_write_private(path: Path, content: str) -> None:
    """Like atomic_write, but the file is created with mode 0600 and the content is
    written byte for byte (no newline translation, no trailing newline added).

    For a secret that is read from a file: the mode is set when the temp file is
    created, so the content is never readable by others, not even briefly."""
    ensure_dir(path.parent)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content.encode("utf-8"))
    os.chmod(tmp_path, 0o600)  # a pre-existing temp file keeps the mode it had
    if path.is_dir():
        shutil.rmtree(path)
    os.replace(tmp_path, path)


def file_mode_problem(directory: Path) -> str | None:
    """Why files in `directory` do not keep the mode they are given, or None when they do.

    A Windows drive mounted into WSL2 without the `metadata` option (DrvFs) refuses chmod
    to a process that does not own the file and ignores it for the owner, so the mode is
    checked after setting it, twice, to catch a chmod that silently does nothing.

    The probe file gets a name of its own, so two runs at once do not remove each other's.
    An OSError while creating it is raised: a directory the caller cannot write to says
    nothing about file modes."""
    if os.name == "nt":
        return None
    ensure_dir(directory)
    fd, name = tempfile.mkstemp(dir=directory, prefix=".papaia-mode-probe-")
    os.close(fd)
    probe = Path(name)
    try:
        for mode in (0o600, 0o644):
            os.chmod(probe, mode)
            kept = stat.S_IMODE(os.stat(probe).st_mode)
            if kept != mode:
                return f"chmod {mode:o} left mode {kept:o}"
    except OSError as exc:
        return f"chmod failed: {exc.strerror or exc}"
    finally:
        try:
            probe.unlink()
        except OSError:
            pass
    return None


# The mode of a file papaia-ctl writes for the stack, whatever the umask of the shell that
# runs it: a container that runs as an account of its own (Keycloak, LibreChat) reads the
# configuration it mounts only when everyone may read it. That is never an `.env` file: its
# values reach every container as environment (write_env_text). A secret that only the host
# reads is written with atomic_write_private or mode=0o600. A folder such a container mounts
# gets SHARED_DIR_BITS (share_tree).
SHARED_FILE_MODE = 0o644
SHARED_DIR_BITS = 0o755


def atomic_write(path: Path, content: str, *, mode: int = SHARED_FILE_MODE) -> None:
    """Write `content` to `path` atomically (write to a sibling temp file,
    then os.replace) so a crash mid-write never leaves a half-written file.

    The file gets `mode`, not what the umask of the calling shell leaves: with `umask 077`
    a rendered keycloak.conf would be 0600 and Keycloak, which does not run as root, could
    not read it. The temp file is created 0600 and gets `mode` before it replaces `path`,
    so a private mode is never preceded by a wider one.

    Self-heals a directory sitting at `path`: Docker auto-vivifies a bind
    mount's host source as an empty directory when a container with
    `restart: unless-stopped` (re)starts while the source file doesn't yet
    exist (e.g. a fresh checkout's `.env` files, before the first `setup`
    run). `os.replace` refuses tmp-file-over-directory with IsADirectoryError,
    which would otherwise crash every subsequent `setup` run as long as that
    container keeps retrying. A `.env`/rendered-config path is never
    legitimately a directory, so removing it here is always correct."""
    ensure_dir(path.parent)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content.encode("utf-8"))
    os.chmod(tmp_path, mode)  # also over the mode a pre-existing temp file had
    if path.is_dir():
        shutil.rmtree(path)
    os.replace(tmp_path, path)


def write_if_changed(path: Path, content: str, *, mode: int = SHARED_FILE_MODE) -> bool:
    """atomic_write, but a regular file that already holds `content` is left in place:
    only its mode is set to `mode` when it differs. Returns whether the file was written.

    A container that mounts a single file (a bind mount, or a Compose secret with `file:`)
    holds the file it found at its start. atomic_write gives the path a new file, so a
    running container keeps the old one, which on some hosts (Docker Desktop) is gone
    from under it: the next read fails with FileNotFoundError until the container is
    recreated. A render that runs while the stack is up must therefore not replace a file
    whose content stays the same. A symbolic link, a directory or a file that cannot be
    read is replaced as atomic_write does."""
    data = content.encode("utf-8")
    try:
        st = os.lstat(path)
        same = stat.S_ISREG(st.st_mode) and path.read_bytes() == data
    except OSError:
        same = False
    if not same:
        atomic_write(path, content, mode=mode)
        return True
    if stat.S_IMODE(st.st_mode) != mode:
        os.chmod(path, mode)
    return False


# ─────────────────────────────────────────────────────────────────────────
# generated Compose overrides
# ─────────────────────────────────────────────────────────────────────────


def with_generated_marker(text: str) -> str:
    """`text` with GENERATED_MARKER as its first line: the one way a generator of a Compose
    override starts its file, whatever header of its own follows."""
    return f"{GENERATED_MARKER}\n{text}"


def generated_override_text(document: object) -> str:
    """A generated Compose override: the marker line, then `document` as YAML."""
    import yaml  # not at module level: `common` is also read without PyYAML

    return with_generated_marker(
        yaml.safe_dump(document, sort_keys=False, default_flow_style=False)
    )


def share_dir(folder: Path) -> None:
    """share_tree for `folder` alone: what lies below it keeps the mode it has. A folder of
    another account keeps its mode too; only its owner may change it."""
    if os.name == "nt" or folder.is_symlink() or not folder.is_dir():
        return
    current = stat.S_IMODE(os.lstat(folder).st_mode)
    if current & SHARED_DIR_BITS != SHARED_DIR_BITS:
        with contextlib.suppress(PermissionError):
            os.chmod(folder, current | SHARED_DIR_BITS)


def share_tree(top: Path) -> None:
    """Give `top` and every folder below it read and search for everyone (SHARED_DIR_BITS
    added to the mode it has): a container that mounts the folder and runs as an account of
    its own lists it only then. A folder made under `umask 077` is 0700. Symbolic links are
    not followed; the files are not touched (atomic_write gives them their mode)."""
    if os.name == "nt" or top.is_symlink() or not top.is_dir():
        return
    for folder, _, _ in os.walk(top, followlinks=False):
        current = stat.S_IMODE(os.lstat(folder).st_mode)
        if current & SHARED_DIR_BITS != SHARED_DIR_BITS:
            os.chmod(folder, current | SHARED_DIR_BITS)


# ─────────────────────────────────────────────────────────────────────────
# the marker of generated overrides
# ─────────────────────────────────────────────────────────────────────────

# The first line of every Compose override papaia-ctl writes into `overrides/` and
# `overrides/addons/`. A file there without it is the operator's own (ADR 0039): `doctor` and
# `overlay drift` leave the generated ones out and report the others.
GENERATED_MARKER = "# papaia-ctl: generated override, do not edit"


def is_generated_override(text: str) -> bool:
    """Whether `text` starts with GENERATED_MARKER."""
    first = text.lstrip("\ufeff").split("\n", 1)[0]
    return first.rstrip() == GENERATED_MARKER


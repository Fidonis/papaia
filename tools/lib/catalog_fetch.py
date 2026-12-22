"""The content of an attached catalog, fetched and copied by the core (ADR 0049).

A catalog is foreign input. Nothing here runs anything of it: a Git catalog is fetched
into a temporary repository with hooks, submodules and attribute filters off, its tree is
checked before a file is written, and every file is compared with its blob. A directory is
walked and read without following a link in any part of a path. Either way the result is a
list of regular files and of links that stay inside the catalog, within fixed limits;
`write_tree` puts that list into a folder, following no link on the way.

Credentials come from the host: its credential helpers and SSH configuration, or a token
in a variable of the environment (`--token-env`), which reaches `git` through its
environment only.

`git` runs through `status.run_command`, from an argument list and without a shell; what
it needs in its environment is set for the duration of the call.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import stat
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import status

# The protocols a catalog is fetched over.
PROTOCOLS = ("https", "ssh")
GIT_TIMEOUT_SECONDS = 300.0

# Limits of a catalog's content, and of what one fetch may write into one file (the pack).
MAX_FILES = 3000
MAX_DIRS = 1000
MAX_DEPTH = 16
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_PATH_LENGTH = 512
MAX_PATHS_TOTAL = 256 * 1024
MAX_PACK_BYTES = 128 * 1024 * 1024
MAX_LINK_LENGTH = 255
_MAX_LINK_STEPS = 40

_REF = re.compile(r"[A-Za-z0-9._/-]{1,200}")
_HOST = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])")
_USER = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,63}")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
# `user@host:path`, the short form of ssh that carries no scheme.
_SCP = re.compile(r"(?:[^/\\@:]+@)?[^/\\:]{2,}:(?![\\]).*")
_DEFAULT_PORTS = {"https": 443, "ssh": 22}
# The mode of an entry in a tree of this module: file, executable file, link.
FILE, EXECUTABLE, LINK = "f", "x", "l"
# What Git sets when it calls a hook or an alias; inherited, they would redirect the fetch.
_REPOSITORY_VARIABLES = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_WORK_TREE",
)
# No conversion and no filter on checkout, whatever the tree or the host configure.
_ATTRIBUTES = "* -filter -text -ident -eol -working-tree-encoding -export-subst -export-ignore\n"


class CatalogSourceError(Exception):
    """A catalog source cannot be used, or its content is not acceptable."""


@dataclass(frozen=True)
class Source:
    # A normalised URL, or the resolved directory of a local catalog.
    value: str
    local: bool


@dataclass(frozen=True)
class Entry:
    path: str  # relative, `/` separated
    mode: str  # FILE, EXECUTABLE or LINK
    digest: str  # sha256 hex of the content; for a link its target


@dataclass(frozen=True)
class Fetched:
    """The content of a source, copied into `folder` of the caller's temporary directory."""

    folder: Path
    entries: tuple[Entry, ...]
    commit: str | None  # None for a directory

    @property
    def content(self) -> str:
        """The commit, or for a directory the hash of its files."""
        return self.commit or tree_digest(self.entries)


# ─── what the operator typed ─────────────────────────────────────────────


def parse_source(value: str) -> Source:
    """A catalog source: an `https://` or `ssh://` URL, or a directory. A URL is
    normalised: scheme and host in lower case, without the default port and without a
    trailing slash, and otherwise as typed."""
    if not value or value.startswith("-") or any(_hidden(c) for c in value):
        raise CatalogSourceError(
            "a catalog is a URL or a directory, without control characters and not starting "
            "with '-'"
        )
    if _URL.match(value):
        return Source(_normalise_url(value), False)
    if _SCP.fullmatch(value):
        raise CatalogSourceError(
            "write the short ssh form as a URL: ssh://user@host/path instead of user@host:path"
        )
    folder = Path(value)
    if not folder.is_dir():
        raise CatalogSourceError(f"'{value}' is neither an https or ssh URL nor a directory")
    return Source(os.path.realpath(folder), True)


def _normalise_url(value: str) -> str:
    if any(c.isspace() for c in value) or any(c in value for c in "\\?#"):
        raise CatalogSourceError("a catalog URL has no spaces, backslashes, query or fragment")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise CatalogSourceError(f"not a URL: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in PROTOCOLS:
        raise CatalogSourceError("a catalog is fetched over https or ssh only")
    user, at, authority = parts.netloc.rpartition("@")
    if "%" in parts.netloc:
        raise CatalogSourceError("the host of a catalog URL takes no percent encoding")
    if at:
        if scheme == "https":
            raise CatalogSourceError(
                "an https URL takes no user, password or token; use the credential helper of "
                "the host or --token-env"
            )
        if ":" in user:
            raise CatalogSourceError("an ssh URL takes a user name, never a password")
        if not _USER.fullmatch(user):
            raise CatalogSourceError("the user name of an ssh URL is not acceptable")
    host = parts.hostname or ""
    if authority.startswith("["):
        host = f"[{host}]"
    if not _HOST.fullmatch(host):
        raise CatalogSourceError("the host of a catalog URL is not a host name or address")
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        if not 1 <= port <= 65535:
            raise CatalogSourceError("the port of a catalog URL is out of range")
        host = f"{host}:{port}"
    path = parts.path.rstrip("/")
    if not path:
        raise CatalogSourceError("a catalog URL names a repository path")
    return f"{scheme}://{user + '@' if at else ''}{host.lower()}{path}"


def check_ref(ref: str) -> str:
    """A branch, tag or commit, as `git fetch` takes it."""
    if not _REF.fullmatch(ref) or ref.startswith(("-", "/", ".")) or ".." in ref:
        raise CatalogSourceError(
            f"'{ref}' is not a branch, tag or commit (letters, digits, . _ / -; no '..' and "
            "not starting with '-', '/' or '.')"
        )
    return ref


def check_variable(name: str) -> str:
    if not _VARIABLE.fullmatch(name):
        raise CatalogSourceError(f"'{name}' is not the name of an environment variable")
    return name


# ─── fetching ────────────────────────────────────────────────────────────


def fetch(
    source: Source, work: Path, *, ref: str | None = None, token_env: str | None = None
) -> Fetched:
    """The content of `source`, copied below the empty temporary directory `work`."""
    folder = work / "content"
    folder.mkdir()
    if source.local:
        if ref or token_env:
            raise CatalogSourceError("--ref and --token-env apply to a catalog URL only")
        entries, read = _local_tree(Path(source.value))
        commit = None
    else:
        repository = work / "repository"
        token = _token(source, token_env)
        with _git_environment(source.value, token):
            commit = _git_fetch(repository, source.value, ref, token)
            listed = _git_tree(repository, commit, token)
            _git(repository, token, "checkout", "--quiet", "--force", "--detach", commit)
        entries, read = listed.entries, _checked_reader(repository, listed.blobs)
    written = write_tree(folder, entries, read)
    check_links(written)
    return Fetched(folder, written, commit)


def _token(source: Source, variable: str | None) -> str | None:
    if variable is None:
        return None
    check_variable(variable)
    if not source.value.startswith("https://"):
        raise CatalogSourceError("--token-env applies to https; ssh uses the keys of the host")
    token = os.environ.get(variable, "")
    if not token or any(c.isspace() or _hidden(c) for c in token):
        raise CatalogSourceError(
            f"the environment variable {variable} holds no token (empty, or with spaces or "
            "control characters)"
        )
    return token


def clean_message(text: str, token: str | None = None) -> str:
    """What `git` or a server said, safe to print and to keep: no control characters,
    no user information of a URL, no token."""
    if token:
        secret = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
        text = text.replace(token, "***").replace(secret, "***")
    text = re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s'\"]*@", r"\1***@", text)
    lines = ["".join(c for c in line if not _hidden(c)).strip() for line in text.splitlines()]
    return " / ".join(line for line in lines if line)[:500]


def _hidden(c: str) -> bool:
    """A control, format, surrogate or private-use character, or an undecodable byte."""
    return c == "�" or unicodedata.category(c) in {"Cc", "Cf", "Cs", "Co"}


@contextlib.contextmanager
def _git_environment(url: str, token: str | None) -> Iterator[None]:
    """The environment of the `git` calls, restored afterwards: no prompt, no askpass, the
    allowed protocols only, none of the variables that point at another repository, and
    the token as a header for this URL alone, which then follows no redirect."""
    saved = dict(os.environ)
    try:
        for key in list(os.environ):
            if key in _REPOSITORY_VARIABLES or key.startswith(("GIT_TRACE", "GIT_CURL")):
                del os.environ[key]
        os.environ.update(
            GIT_TERMINAL_PROMPT="0",
            GIT_ASKPASS="",
            SSH_ASKPASS_REQUIRE="never",
            GIT_ALLOW_PROTOCOL=":".join(PROTOCOLS),
            LC_ALL="C",
        )
        if not ("GIT_SSH_COMMAND" in os.environ or "GIT_SSH" in os.environ):
            configured = status.run_command(["git", "config", "--get", "core.sshCommand"], 15)
            if configured.returncode != 0:
                os.environ["GIT_SSH_COMMAND"] = "ssh -oBatchMode=yes"
        if token:
            secret = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
            count = os.environ.get("GIT_CONFIG_COUNT", "")
            first = int(count) if count.isdigit() else 0
            pairs = [
                (f"http.{url}.extraHeader", f"Authorization: Basic {secret}"),
                ("http.followRedirects", "false"),
            ]
            for number, (key, value) in enumerate(pairs, first):
                os.environ[f"GIT_CONFIG_KEY_{number}"] = key
                os.environ[f"GIT_CONFIG_VALUE_{number}"] = value
            os.environ["GIT_CONFIG_COUNT"] = str(first + len(pairs))
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


@contextlib.contextmanager
def _file_size_limit(limit: int) -> Iterator[None]:
    """No file a child writes grows beyond `limit`: the bound of a download."""
    import resource  # POSIX only

    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    bounded = limit if soft == resource.RLIM_INFINITY else min(soft, limit)
    resource.setrlimit(resource.RLIMIT_FSIZE, (bounded, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def git_argv(repository: Path, *args: str) -> list[str]:
    """One `git` call in `repository`: no hooks, no file system monitor, only the allowed
    protocols, objects checked on arrival and kept as one pack, no line-ending or link
    conversion."""
    config = [
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.autocrlf=false",
        "core.symlinks=false",
        "protocol.allow=never",
        *(f"protocol.{protocol}.allow=always" for protocol in PROTOCOLS),
        "transfer.fsckObjects=true",
        # Takes precedence over the line above; a setting of the host must not switch it off.
        "fetch.fsckObjects=true",
        "transfer.unpackLimit=1",
        "fetch.unpackLimit=1",
        "submodule.recurse=false",
    ]
    argv = ["git"]
    for setting in config:
        argv += ["-c", setting]
    return [*argv, "-C", str(repository), *args]


def _git(repository: Path, token: str | None, *args: str) -> str:
    result = status.run_command(git_argv(repository, *args), GIT_TIMEOUT_SECONDS)
    if result.returncode != 0:
        said = clean_message(result.stderr, token) or f"exit code {result.returncode}"
        raise CatalogSourceError(f"git {args[0]} failed: {said}")
    return result.stdout


def _git_fetch(repository: Path, url: str, ref: str | None, token: str | None) -> str:
    repository.mkdir()
    _git(repository, token, "init", "--quiet", "--template=")
    info = repository / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text(_ATTRIBUTES, encoding="ascii")
    with _file_size_limit(MAX_PACK_BYTES):
        _git(
            repository, token, "fetch", "--quiet", "--depth=1", "--no-tags",
            "--no-recurse-submodules", "--", url, check_ref(ref) if ref else "HEAD",
        )  # fmt: skip
    commit = _git(repository, token, "rev-parse", "--verify", "FETCH_HEAD^{commit}").strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise CatalogSourceError("git did not name a commit")
    return commit


@dataclass(frozen=True)
class _Tree:
    entries: list[Entry]
    blobs: dict[str, str]  # path -> object id


def _git_tree(repository: Path, commit: str, token: str | None) -> _Tree:
    """The files and links of `commit` that a catalog ships. Everything a checkout of it
    writes, shipped or not, meets the limits before any of it is written. Trees are listed
    one by one, so that a tree naming the same subtree over and over meets the limit
    before it is expanded. Submodules are left out."""
    entries: list[Entry] = []
    blobs: dict[str, str] = {}
    limits = _Limits()
    pending = [(f"{commit}^{{tree}}", "", 0, True)]
    while pending:
        tree, prefix, depth, inside = pending.pop()
        listing = _git(repository, token, "ls-tree", "-z", "-l", tree)
        for row in filter(None, listing.split("\0")):
            meta, tab, name = row.partition("\t")
            fields = meta.split()
            if not tab or len(fields) != 4:
                raise CatalogSourceError("git ls-tree answered in an unexpected form")
            mode, kind, oid, size = fields
            path = prefix + _name(name)
            shipped = inside and _shipped(name)
            if mode == "160000" or kind == "commit":
                limits.directory(path, depth + 1)  # checked out as an empty folder
                continue
            if kind == "tree":
                limits.directory(path, depth + 1)
                pending.append((oid, f"{path}/", depth + 1, shipped))
                continue
            if kind != "blob" or mode not in ("100644", "100755", "100664", "120000"):
                raise CatalogSourceError(f"'{path}' is neither a file nor a link")
            if not size.isdigit():
                raise CatalogSourceError("git ls-tree answered in an unexpected form")
            link = mode == "120000"
            limits.file(path, int(size), link)
            if shipped:
                entries.append(
                    Entry(path, LINK if link else EXECUTABLE if mode == "100755" else FILE, "")
                )
                blobs[path] = oid
    return _Tree(entries, blobs)


def blob_id(data: bytes, length: int = 40) -> str:
    """The object id Git gives `data`: SHA-1, or SHA-256 in a repository of that format."""
    digest = hashlib.sha1(usedforsecurity=False) if length == 40 else hashlib.sha256()
    digest.update(b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest()


def _checked_reader(repository: Path, blobs: Mapping[str, str]) -> Callable[[Entry], bytes]:
    """The bytes of a checked-out file, only when they are the blob of the commit."""

    def read(entry: Entry) -> bytes:
        data = _read_file(repository / entry.path, MAX_FILE_BYTES)
        oid = blobs[entry.path]
        if blob_id(data, len(oid)) != oid:
            raise CatalogSourceError(f"'{entry.path}' was not checked out as the commit has it")
        return data

    return read


# ─── directories ─────────────────────────────────────────────────────────


class _Limits:
    def __init__(self) -> None:
        self.files = self.directories = self.total = self.paths = 0

    def _path(self, path: str) -> None:
        self.paths += len(path.encode("utf-8"))
        if len(path) > MAX_PATH_LENGTH or self.paths > MAX_PATHS_TOTAL:
            raise CatalogSourceError("the catalog has paths that are too long")

    def directory(self, path: str, depth: int) -> None:
        self.directories += 1
        self._path(path)
        if depth > MAX_DEPTH or self.directories > MAX_DIRS:
            raise CatalogSourceError(
                f"the catalog has more than {MAX_DIRS} folders or is deeper than {MAX_DEPTH}"
            )

    def file(self, path: str, size: int, link: bool) -> None:
        self.files += 1
        self.total += size
        self._path(path)
        if self.files > MAX_FILES:
            raise CatalogSourceError(f"the catalog has more than {MAX_FILES} files")
        if size > (MAX_LINK_LENGTH if link else MAX_FILE_BYTES):
            raise CatalogSourceError(f"'{path}' is too large ({size} bytes)")
        if self.total > MAX_TOTAL_BYTES:
            raise CatalogSourceError(f"the catalog is larger than {MAX_TOTAL_BYTES} bytes")


def _name(name: str) -> str:
    if name in ("", ".", "..") or "/" in name or any(_hidden(c) for c in name):
        raise CatalogSourceError(f"the catalog has a file name that is not acceptable: {name!r}")
    return name


def _shipped(name: str) -> bool:
    """Whether a file or folder of this name belongs to what a catalog ships: not the Git
    folder and not an `.env` file, which holds the values of an installation."""
    lowered = name.lower()
    if lowered == ".git":
        return False
    return not lowered.startswith(".env") or lowered == ".env.example"


def _read_file(path: Path, limit: int, folder: int | None = None) -> bytes:
    """The bytes of a regular file; with the descriptor `folder`, of the file of that name
    in it."""
    try:
        fd = os.open(
            path if folder is None else path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=folder,
        )
    except OSError as exc:
        raise CatalogSourceError(f"{path} cannot be read: {exc}") from None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise CatalogSourceError(f"{path} is not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise CatalogSourceError(f"{path} is larger than {limit} bytes")
    return data


@contextlib.contextmanager
def _directory(path: Path) -> Iterator[int]:
    """A descriptor of the directory `path`, absolute and resolved, following no link in
    any part of it: a folder that is swapped for a link while the catalog is read must not
    lead to files outside it."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    # The folders on the way only need to be passed through, not listed.
    through = flags | getattr(os, "O_PATH", os.O_RDONLY)
    fd = None
    try:
        fd = os.open(path.anchor, through)
        for number, part in enumerate(path.parts[1:], 2):
            last = number == len(path.parts)
            below = os.open(part, flags | os.O_RDONLY if last else through, dir_fd=fd)
            os.close(fd)
            fd = below
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        raise CatalogSourceError(f"{path} cannot be read (a link is refused): {exc}") from None
    try:
        yield fd
    finally:
        os.close(fd)


def _local_tree(root: Path) -> tuple[list[Entry], Callable[[Entry], bytes]]:
    """The files and links below the resolved directory `root`, links not followed."""
    entries: list[Entry] = []
    limits = _Limits()
    targets: dict[str, str] = {}
    pending = [("", 0)]
    while pending:
        prefix, depth = pending.pop()
        with _directory(root / prefix) as folder:
            try:
                names = sorted(os.listdir(folder))
                found = [
                    (name, os.stat(name, dir_fd=folder, follow_symlinks=False))
                    for name in names
                    if _shipped(name)
                ]
                links = {
                    name: os.readlink(name, dir_fd=folder)
                    for name, info in found
                    if stat.S_ISLNK(info.st_mode)
                }
            except OSError as exc:
                raise CatalogSourceError(f"{root / prefix} cannot be read: {exc}") from None
        for name, info in found:
            path = prefix + _name(name)
            if stat.S_ISDIR(info.st_mode):
                limits.directory(path, depth + 1)
                pending.append((f"{path}/", depth + 1))
            elif stat.S_ISLNK(info.st_mode):
                targets[path] = links[name]
                limits.file(path, len(os.fsencode(targets[path])), True)
                entries.append(Entry(path, LINK, ""))
            elif stat.S_ISREG(info.st_mode):
                limits.file(path, info.st_size, False)
                mode = EXECUTABLE if info.st_mode & stat.S_IXUSR else FILE
                entries.append(Entry(path, mode, ""))
            else:
                raise CatalogSourceError(f"'{path}' is neither a file, a folder nor a link")

    def read(entry: Entry) -> bytes:
        if entry.mode == LINK:
            return os.fsencode(targets[entry.path])
        path = root / entry.path
        with _directory(path.parent) as folder:
            return _read_file(path, MAX_FILE_BYTES, folder)

    return entries, read


# ─── the copy ────────────────────────────────────────────────────────────


@contextlib.contextmanager
def folder_at(
    root: int, parts: Sequence[str], owner: tuple[int, int] | None
) -> Iterator[int]:
    """The descriptor of the folder `parts` below the folder `root`, created as needed,
    following no link. `owner` gets what is created."""
    fd = os.dup(root)
    try:
        for part in parts:
            created = False
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o755, dir_fd=fd)
                created = True
            below = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = below
            if created:
                os.fchmod(fd, 0o755)
                if owner is not None:
                    os.fchown(fd, *owner)
        yield fd
    finally:
        os.close(fd)


def write_tree(
    folder: Path | int,
    entries: Sequence[Entry],
    read: Callable[[Entry], bytes],
    *,
    owner: tuple[int, int] | None = None,
) -> tuple[Entry, ...]:
    """Write `entries` into the empty `folder` (a path or an open descriptor), links last,
    so that no file is ever written through one. Returns them with their digests."""
    opened = None if isinstance(folder, int) else os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    root = folder if opened is None else opened
    written: list[Entry] = []
    try:
        for entry in sorted(entries, key=lambda e: (e.mode == LINK, e.path)):
            *parents, name = entry.path.split("/")
            data = read(entry)
            with folder_at(root, parents, owner) as parent:
                if entry.mode == LINK:
                    target = os.fsdecode(data)
                    if not target or any(_hidden(c) for c in target):
                        raise CatalogSourceError(f"'{entry.path}' is a link with no usable target")
                    os.symlink(target, name, dir_fd=parent)
                    if owner is not None:
                        os.chown(name, *owner, dir_fd=parent, follow_symlinks=False)
                    written.append(Entry(entry.path, LINK, target))
                    continue
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(name, flags, 0o600, dir_fd=parent), "wb") as handle:
                    handle.write(data)
                    os.fchmod(handle.fileno(), 0o755 if entry.mode == EXECUTABLE else 0o644)
                    if owner is not None:
                        os.fchown(handle.fileno(), *owner)
                written.append(Entry(entry.path, entry.mode, hashlib.sha256(data).hexdigest()))
    except OSError as exc:
        raise CatalogSourceError(f"the catalog cannot be copied: {exc}") from None
    finally:
        if opened is not None:
            os.close(opened)
    return tuple(sorted(written, key=lambda e: e.path))


def check_links(entries: Sequence[Entry]) -> None:
    """Every link resolves to a file or folder of `entries`, without ever leaving the
    catalog on the way, not even to come back."""
    links = {tuple(e.path.split("/")): e.digest for e in entries if e.mode == LINK}
    files = {tuple(e.path.split("/")) for e in entries if e.mode != LINK}
    folders = {path[:depth] for path in [*files, *links] for depth in range(len(path))}
    for path, target in links.items():
        current = list(path[:-1])
        rest = target.split("/")
        steps = 0
        problem = "leaves the catalog" if target.startswith("/") else None
        while rest and not problem:
            part = rest.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if not current:
                    problem = "leaves the catalog"
                else:
                    current.pop()
                continue
            here = (*current, part)
            if here in links:
                steps += 1
                if steps > _MAX_LINK_STEPS or links[here].startswith("/"):
                    problem = "is a loop or leaves the catalog"
                rest = links[here].split("/") + rest
            elif here in folders:
                current.append(part)
            elif here in files and not rest:
                current.append(part)
            else:
                problem = "points at nothing the catalog ships"
        if problem:
            raise CatalogSourceError(f"the link '{'/'.join(path)}' {problem}")


def tree_digest(entries: Sequence[Entry]) -> str:
    """`sha256:<hex>` over paths, modes and contents."""
    rows = sorted([e.path, e.mode, e.digest] for e in entries)
    data = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def copy_reader(folder: Path) -> Callable[[Entry], bytes]:
    """The bytes of the entries of a copy in `folder`, for `write_tree`."""

    def read(entry: Entry) -> bytes:
        if entry.mode == LINK:
            return os.fsencode(os.readlink(folder / entry.path))
        return _read_file(folder / entry.path, MAX_FILE_BYTES)

    return read


def current_digest(folder: Path, entry: Entry) -> str | None:
    """The digest the file or link of `entry` has in `folder` now, or None when it is
    missing, unreadable or of another kind."""
    path = folder / entry.path
    try:
        if entry.mode == LINK:
            return os.readlink(path)
        executable = bool(path.lstat().st_mode & stat.S_IXUSR)
        if executable != (entry.mode == EXECUTABLE):
            return None
        return hashlib.sha256(_read_file(path, MAX_FILE_BYTES)).hexdigest()
    except (OSError, CatalogSourceError):
        return None

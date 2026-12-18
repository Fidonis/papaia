"""LocalAI as a host process on an Apple Silicon Mac (`LOCALAI_RUNTIME=native`).

Docker Desktop's Linux VM has no access to the Apple GPU, so a LocalAI container on a Mac
always runs on the CPU. LocalAI publishes a signed macOS binary with every release; run
natively, it uses Metal with the same model list and the same LiteLLM registration as the
container (docs/adr/0012-serve-local-inference-on-apple-silicon-through-a-native-localai.md).

Everything lives below one directory per installation, `localai_home`:

    <PAPAIA_WORKSPACE_DIR>/localai/<COMPOSE_PROJECT_NAME>/
        bin/local-ai-<version>   the verified binary of the pinned release
        run-localai              the start script (mode 0700, no key inside)
        run-localai.key-sha256   the sha256 of the key the job was last started with
        run-localai.restart-pending
                                 a restart of the job is due (a new binary, start script
                                 or key) that no `start` has carried out yet
        models/                model files and YAMLs (bind-mounted into the init job)
        backends/                the Metal backend LocalAI downloads on its first start
        data/, configuration/,   LocalAI's own state (written into its working directory;
        cache/, downloading/     cache/ and downloading/ since v4.12)
        docker/                  an empty registry configuration for the backend pull
        logs/localai.log         stdout and stderr of the launchd job

It lies outside $PAPAIA_CONFIG_DIR, which the backup archives in full, and below /Users,
which Docker Desktop shares with its VM (the init job writes the models there).

launchd runs the process as a LaunchAgent of the logged-in user,
`~/Library/LaunchAgents/de.fidonis.papaia.<COMPOSE_PROJECT_NAME>.localai.plist`, so it
survives the shell that started it and comes back after a login. `start` enables and loads
the job, `stop` unloads and disables it: a stopped stack stays stopped after a restart.
"""

from __future__ import annotations

import errno
import hashlib
import os
import platform
import plistlib
import re
import shlex
import shutil
import socket
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from . import common, gen_override, status

RUNTIME_KEY = "LOCALAI_RUNTIME"
CONTAINER = "container"
NATIVE = "native"
RUNTIMES = (CONTAINER, NATIVE)

OVERRIDE_NAME = "docker-compose.localai-runtime.override.yml"

RELEASE_BASE = "https://github.com/mudler/LocalAI/releases/download"
_ASSET = "local-ai-{version}-darwin-arm64"
_CHECKSUMS = "LocalAI-{version}-checksums.txt"
_BINARY_PREFIX = "local-ai-"

# What `setup` puts into the overlay model list when the runtime becomes native: one chat
# model and the embedding model RAG_EMBEDDINGS_MODEL names. Qwen2.5-7B (Q5_K_M, 5.4 GB)
# because it runs at about 58 tokens/s on Metal (measured on a 128 GB Mac); whether it fits
# a 16 GB Mac next to the stack is not measured yet (ADR 0012). The 1.5B line of the
# shipped list stays available for smaller machines.
NATIVE_DEFAULT_MODELS = (
    "https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/main/"
    "Qwen2.5-7B-Instruct-Q5_K_M.gguf",
    "https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF/resolve/main/"
    "nomic-embed-text-v1.5.Q8_0.gguf",
)

_MODELS_OVERLAY = "overlay/ai/localai/models.txt"
_SHIPPED_MODELS = "src/ai/localai/models.txt"

DOWNLOAD_TIMEOUT_SECONDS = 60
PROBE_TIMEOUT_SECONDS = 3
_CHUNK = 1 << 20

Opener = Callable[[str], IO[bytes]]


class InstallError(Exception):
    """A binary that could not be installed: the network, the checksum, the pin."""


class LaunchdError(Exception):
    """A launchctl call that failed; the message carries what launchctl said."""


def _open(url: str) -> IO[bytes]:
    return urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS)  # noqa: S310 - fixed https URL


# ── settings ────────────────────────────────────────────────────────────────


def runtime(root_env: dict[str, str]) -> str:
    """The stored runtime; anything but `native` is the container."""
    return NATIVE if root_env.get(RUNTIME_KEY, "").strip() == NATIVE else CONTAINER


def stored_runtime(config_dir: Path) -> str:
    return runtime(common.parse_env_file(config_dir / ".env"))


# Setup derives PAPAIA_WORKSPACE_DIR only for a checkout named `papaia`; a rerun of setup
# does not help in another one, so the message does not suggest it.
WORKSPACE_UNSET = (
    "PAPAIA_WORKSPACE_DIR is not set. The native LocalAI keeps its files below it; setup"
    " derives it from a checkout named 'papaia', otherwise set it in the root .env"
)


def localai_home(root_env: dict[str, str]) -> Path:
    """`<PAPAIA_WORKSPACE_DIR>/localai/<COMPOSE_PROJECT_NAME>`: derived, not a setting.

    The project name keeps several installations on one Mac apart."""
    from . import envtree

    workspace = root_env.get("PAPAIA_WORKSPACE_DIR", "").strip()
    if (
        not workspace
        or common.is_placeholder(workspace)
        or workspace == envtree._WORKSPACE_DIR_PLACEHOLDER
    ):
        raise InstallError(WORKSPACE_UNSET)
    project = root_env.get("COMPOSE_PROJECT_NAME", "").strip() or status.DEFAULT_PROJECT
    return Path(workspace) / "localai" / project


def port(root_env: dict[str, str]) -> str:
    return root_env.get("LOCALAI_EXT_PORT", "").strip() or "8080"


def public_url(root_env: dict[str, str]) -> str:
    """The web UI is reachable on the Mac only."""
    return f"http://localhost:{port(root_env)}"


def api_base(root_env: dict[str, str]) -> str:
    """Where LiteLLM's container reaches the host process. Docker Desktop resolves the
    name itself; LocalAI listens on 127.0.0.1, which Docker Desktop forwards to."""
    return f"http://host.docker.internal:{port(root_env)}/v1"


def pinned_version(repo_root: Path) -> str:
    """The version of the `localai` image in the core compose file, read on every run: one
    pin serves both runtimes, and an upgrade that moves it moves the binary too."""
    base = gen_override._localai_base_image(repo_root)
    if base is None:
        raise InstallError("the LocalAI image in src/ai/localai/docker-compose.yml is not pinned")
    return base[1]


def asset_name(version: str) -> str:
    return _ASSET.format(version=version)


def binary_url(version: str) -> str:
    return f"{RELEASE_BASE}/{version}/{asset_name(version)}"


def checksums_url(version: str) -> str:
    return f"{RELEASE_BASE}/{version}/{_CHECKSUMS.format(version=version)}"


def binary_path(home: Path, version: str) -> Path:
    return home / "bin" / f"{_BINARY_PREFIX}{version}"


def script_path(home: Path) -> Path:
    return home / "run-localai"


def _version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Sort key of a release tag: numeric parts as numbers, so v4.10.0 > v4.7.1. LocalAI
    tags are plain vX.Y.Z; a part that is not a number sorts after the numbers of its place
    so the comparison never mixes types."""
    parts = version.lstrip("vV").replace("-", ".").split(".")
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts)


def installed_version(home: Path) -> str | None:
    """The version of the newest binary in `bin/` by version number, or None."""
    found = [
        p.name[len(_BINARY_PREFIX) :]
        for p in (home / "bin").glob(f"{_BINARY_PREFIX}*")
        if p.is_file() and not p.name.endswith(".part")
    ]
    return max(found, key=_version_key) if found else None


# ── host ────────────────────────────────────────────────────────────────────


def host_supported(
    *,
    system: str | None = None,
    machine: str | None = None,
    docker_desktop: Callable[[], bool] | None = None,
) -> tuple[bool, str]:
    """(supported, why not): Darwin on arm64 with Docker Desktop, not inside a container."""
    if common.in_container():
        return False, "papaia-ctl runs inside a container here, not on the Mac"
    system = system if system is not None else platform.system()
    machine = machine if machine is not None else platform.machine()
    if system != "Darwin" or machine != "arm64":
        return (
            False,
            f"the native LocalAI runs on Apple Silicon Macs only (this is {system}/{machine})",
        )
    if docker_desktop is None:
        from . import envtree

        docker_desktop = envtree._is_docker_desktop
    if not docker_desktop():
        return (
            False,
            "the native LocalAI needs Docker Desktop (it is reached at host.docker.internal)",
        )
    return True, ""


# ── install ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class InstallResult:
    version: str
    binary: Path
    script: Path
    # True when this run put a new binary in place; False for an idempotent rerun.
    changed: bool
    # The version installed before, when it was another one.
    replaced: str | None = None
    # True when the start script changed (a new port, a new binary path).
    script_changed: bool = False
    # True when LOCALAI_API_KEY changed since the last install step (`setup --force`, a
    # restore): the process reads the key once, when it starts.
    key_changed: bool = False
    # True when an earlier install step asked for a restart that has not happened yet (a
    # `start` that ended before `localai-native-start`, e.g. at a failed `docker compose up`).
    pending: bool = False

    @property
    def restart(self) -> bool:
        """Whether a running job has to be restarted to pick up what changed."""
        return self.changed or self.script_changed or self.key_changed or self.pending


def _expected_sha256(text: str, version: str) -> str:
    wanted = asset_name(version)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == wanted:
            digest = parts[0].lower()
            if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    raise InstallError(f"{_CHECKSUMS.format(version=version)} has no checksum for {wanted}")


def install(
    home: Path,
    version: str,
    *,
    opener: Opener | None = None,
    announce: Callable[[str], None] | None = None,
) -> tuple[Path, bool, str | None]:
    """Put the verified binary of `version` at `bin/local-ai-<version>`.

    Download to a temporary file next to the target, compare its sha256 with the release's
    checksum file, make it executable and rename it into place. Binaries of other versions
    are removed afterwards. A present binary of this version is kept (idempotent). Before a
    download, `announce` gets the version. Returns (path, changed, replaced version)."""
    opener = opener or _open
    target = binary_path(home, version)
    before = installed_version(home)
    if target.is_file():
        _remove_other_binaries(home, keep=target)
        return target, False, None
    if announce is not None:
        announce(version)
    try:
        with opener(checksums_url(version)) as response:
            expected = _expected_sha256(response.read().decode("utf-8", "replace"), version)
        common.ensure_dir(target.parent)
        partial = target.with_name(target.name + ".part")
        digest = hashlib.sha256()
        with opener(binary_url(version)) as response, open(partial, "wb") as handle:
            while chunk := response.read(_CHUNK):
                digest.update(chunk)
                handle.write(chunk)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        _discard(target)
        raise InstallError(f"could not download LocalAI {version}: {exc}") from exc
    if digest.hexdigest() != expected:
        _discard(target)
        raise InstallError(
            f"the downloaded LocalAI {version} does not match its published checksum;"
            " nothing was installed"
        )
    os.chmod(partial, 0o755)
    os.replace(partial, target)
    _remove_other_binaries(home, keep=target)
    return target, True, before if before and before != version else None


def _discard(target: Path) -> None:
    target.with_name(target.name + ".part").unlink(missing_ok=True)


def _remove_other_binaries(home: Path, *, keep: Path) -> None:
    for path in (home / "bin").glob(f"{_BINARY_PREFIX}*"):
        if path != keep:
            path.unlink(missing_ok=True)


def run_script(home: Path, binary: Path, config_dir: Path, listen_port: str) -> str:
    """The start script. It reads the key from the LocalAI `.env` each time it runs, so
    the key is in no file but the two `.env` files, and a changed key needs no new script
    (only a restart, see write_key_fingerprint).

    No LOCALAI_AUTH: the darwin binary is built without the SQLite user database and does
    not start with it. The key alone protects /v1, /api and /metrics; /readyz is open.
    LocalAI writes data/ and configuration/ into its working directory, hence the cd.

    DOCKER_CONFIG points at an empty directory: LocalAI pulls its Metal backend as an OCI
    image and reads the registry credentials Docker's way. Docker Desktop's
    ~/.docker/config.json names the `osxkeychain` helper, which lies in /usr/local/bin,
    outside the PATH launchd gives a job, so the pull failed and LocalAI ran without a
    backend. The backend images are public; an empty configuration pulls them anonymously.

    From LocalAI 5 on, the add-on owner, the server-side chats and the collections stay off
    (the same three settings as the container's compose file): the process is the inference
    engine behind LiteLLM, and the key protects only the API. The prompt cache stays in
    memory, as in the container: without LOCALAI_PROMPT_CACHE_DISK=false LocalAI 5 also
    writes the prompts it evicts to data/prompt-cache (see remove_prompt_cache_on_disk)."""
    q = shlex.quote
    env_file = config_dir / "ai" / "localai" / ".env"
    return (
        "#!/bin/sh\n"
        "# Starts the native LocalAI of this papAIa installation. Written by papaia-ctl start;\n"
        "# changes are overwritten.\n"
        "set -eu\n"
        f"cd {q(str(home))}\n"
        f"key=$(sed -n 's/^LOCALAI_API_KEY=//p' {q(str(env_file))} | tail -n 1)\n"
        'if [ -z "$key" ]; then\n'
        f'    echo "LOCALAI_API_KEY is missing in {env_file}; run papaia-ctl start." >&2\n'
        "    exit 1\n"
        "fi\n"
        'LOCALAI_API_KEY="$key"\n'
        f"LOCALAI_ADDRESS=127.0.0.1:{listen_port}\n"
        f"LOCALAI_MODELS_PATH={q(str(home / 'models'))}\n"
        f"LOCALAI_BACKENDS_PATH={q(str(home / 'backends'))}\n"
        "LOCALAI_EXTERNAL_BACKENDS=llama-cpp\n"
        "LOCALAI_ADDONS_ENABLED=false\n"
        "LOCALAI_DISABLE_CHATS=true\n"
        "LOCALAI_DISABLE_COLLECTIONS=true\n"
        "LOCALAI_PROMPT_CACHE_DISK=false\n"
        f"DOCKER_CONFIG={q(str(home / 'docker'))}\n"
        "export LOCALAI_API_KEY LOCALAI_ADDRESS LOCALAI_MODELS_PATH LOCALAI_BACKENDS_PATH"
        " LOCALAI_EXTERNAL_BACKENDS LOCALAI_ADDONS_ENABLED LOCALAI_DISABLE_CHATS"
        " LOCALAI_DISABLE_COLLECTIONS LOCALAI_PROMPT_CACHE_DISK DOCKER_CONFIG\n"
        f"exec {q(str(binary))} run\n"
    )


def write_run_script(home: Path, binary: Path, config_dir: Path, listen_port: str) -> bool:
    """Write the start script; True when its content changed."""
    path = script_path(home)
    content = run_script(home, binary, config_dir, listen_port)
    changed = _read_text(path) != content
    common.atomic_write_private(path, content)
    os.chmod(path, 0o700)
    return changed


def remove_prompt_cache_on_disk(home: Path) -> bool:
    """Delete data/prompt-cache below the home, which LocalAI 5 wrote before the start
    script switched the disk part of its prompt cache off; the rest of data/ stays. True
    when something was removed."""
    path = home / "data" / "prompt-cache"
    if path.is_symlink() or path.is_file():
        path.unlink()
        return True
    if path.is_dir():
        shutil.rmtree(path)
        return True
    return False


def fingerprint_path(home: Path) -> Path:
    return home / "run-localai.key-sha256"


def key_fingerprint(config_dir: Path) -> str:
    """The sha256 of LOCALAI_API_KEY in the LocalAI `.env`, as the start script reads it
    (the last line wins, the value as written). Never the key itself: it stays in the two
    `.env` files only."""
    value = ""
    try:
        text = (config_dir / "ai" / "localai" / ".env").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        text = ""
    for line in text.splitlines():
        if line.startswith("LOCALAI_API_KEY="):
            value = line[len("LOCALAI_API_KEY=") :]
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def write_key_fingerprint(home: Path, config_dir: Path) -> bool:
    """Store the fingerprint of the key next to the start script; True when it changed.

    The script reads the key once, when LocalAI starts, so a new key (`setup --force`, a
    restore of another installation's configuration) needs a restart of a running job,
    although the script itself stays the same. A missing file counts as a change: a job
    started before the fingerprint existed is restarted once."""
    path = fingerprint_path(home)
    content = key_fingerprint(config_dir) + "\n"
    changed = _read_text(path) != content
    if changed:
        common.atomic_write_private(path, content)
    return changed


def restart_marker_path(home: Path) -> Path:
    return home / "run-localai.restart-pending"


def restart_pending(home: Path) -> bool:
    """Whether a restart of the job is due that no `start` has carried out yet."""
    return restart_marker_path(home).is_file()


def mark_restart_pending(home: Path) -> None:
    """Remember that the job has to be restarted. The install step puts the new binary,
    script and key fingerprint in place before `docker compose up`, the restart follows
    after it: without the marker a `start` that ends in between would lose the restart,
    since the next install step finds everything already in place."""
    common.atomic_write_private(restart_marker_path(home), "pending\n")


def clear_restart_pending(home: Path) -> None:
    restart_marker_path(home).unlink(missing_ok=True)


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def install_for(
    config_dir: Path,
    repo_root: Path,
    *,
    opener: Opener | None = None,
    announce: Callable[[str], None] | None = None,
) -> InstallResult:
    """The `start` step: binary, start script and the models directory of this installation."""
    root = common.parse_env_file(config_dir / ".env")
    home = localai_home(root)
    version = pinned_version(repo_root)
    for sub in ("models", "backends", "docker"):
        common.ensure_dir(home / sub)
    remove_prompt_cache_on_disk(home)
    pending = restart_pending(home)
    binary, changed, replaced = install(home, version, opener=opener, announce=announce)
    script_changed = write_run_script(home, binary, config_dir, port(root))
    key_changed = write_key_fingerprint(home, config_dir)
    if changed or script_changed or key_changed:
        mark_restart_pending(home)
    return InstallResult(
        version,
        binary,
        script_path(home),
        changed,
        replaced,
        script_changed=script_changed,
        key_changed=key_changed,
        pending=pending,
    )


# ── models ──────────────────────────────────────────────────────────────────


def seed_models(config_dir: Path, repo_root: Path) -> Path | None:
    """Write the overlay model list once: the shipped list plus NATIVE_DEFAULT_MODELS as
    active lines. An existing overlay list is the operator's and stays as it is; so does
    the seeded one when the runtime goes back to `container`. Returns the path written."""
    target = config_dir / _MODELS_OVERLAY
    if target.exists():
        return None
    shipped = (repo_root / _SHIPPED_MODELS).read_text(encoding="utf-8")
    block = (
        "\n# ── Native runtime on Apple Silicon (seeded once by papaia-ctl setup) ──────\n"
        + "".join(f"{url}\n" for url in NATIVE_DEFAULT_MODELS)
    )
    common.atomic_write(target, shipped.rstrip("\n") + "\n" + block)
    return target


# ── probe ───────────────────────────────────────────────────────────────────


def probe_url(root_env: dict[str, str], *, inside_container: bool) -> str:
    host = "host.docker.internal" if inside_container else "127.0.0.1"
    return f"http://{host}:{port(root_env)}/readyz"


def probe(url: str, *, opener: Opener | None = None) -> bool:
    """Whether /readyz answers (it needs no key)."""
    try:
        with (opener or _probe_open)(url) as response:
            return 200 <= getattr(response, "status", 200) < 300
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        return False


def _probe_open(url: str) -> IO[bytes]:
    return urllib.request.urlopen(url, timeout=PROBE_TIMEOUT_SECONDS)  # noqa: S310 - local URL


def wait_ready(
    url: str,
    timeout: float,
    *,
    ready: Callable[[str], bool] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    interval: float = 1.0,
) -> bool:
    """Probe `url` until it answers or `timeout` seconds have passed."""
    ready = ready or probe
    deadline = clock() + timeout
    while True:
        if ready(url):
            return True
        if clock() >= deadline:
            return False
        sleep(interval)


# ── the port ────────────────────────────────────────────────────────────────

LSOF_TIMEOUT_SECONDS = 10
LOG_TAIL_LINES = 5
_LOG_TAIL_BYTES = 8192
PortCheck = Callable[[str], bool]


def port_free(listen_port: str) -> bool:
    """Whether LocalAI can listen on `127.0.0.1:<listen_port>` right now.

    The bind test mirrors Go's `net.Listen`, which LocalAI uses: a stream socket with
    SO_REUSEADDR. A plain bind would report a port as busy that is only in TIME_WAIT after
    LocalAI stopped, and the job would start fine. Only "address in use" counts as busy:
    a port that cannot be bound for another reason (a number out of range, a privileged
    port) is left to LocalAI, whose log then says why."""
    try:
        number = int(listen_port)
    except ValueError:
        return True
    probe_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe_socket.bind(("127.0.0.1", number))
    except OverflowError:
        return True  # outside 0-65535: bind() does not report it as an OSError
    except OSError as exc:
        return exc.errno != errno.EADDRINUSE
    finally:
        probe_socket.close()
    return True


@dataclass(frozen=True)
class Listener:
    pid: int
    command: str

    def describe(self) -> str:
        return f"{self.command} (pid {self.pid})"


def listeners(listen_port: str, *, run: status.Runner | None = None) -> list[Listener]:
    """The processes that listen on the port, from `lsof`. Empty when lsof is missing, has
    no right to see the process (another user's) or finds none: callers treat "unknown"
    and "none" alike."""
    if not listen_port.isdigit():
        return []
    result = _runner(run)(
        ["lsof", "-nP", f"-iTCP:{int(listen_port)}", "-sTCP:LISTEN", "-Fpc"], LSOF_TIMEOUT_SECONDS
    )
    found: list[Listener] = []
    pid: int | None = None
    for line in result.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("c") and pid is not None:
            found.append(Listener(pid, line[1:] or "unknown process"))
            pid = None
    return found


def port_conflict(
    root_env: dict[str, str],
    *,
    own_pid: int | None = None,
    free: PortCheck | None = None,
    run: status.Runner | None = None,
) -> str | None:
    """Why LocalAI cannot listen on its port, or None when it can.

    `own_pid`: the process of this installation's running job. It holds the port
    legitimately, so a listener with that pid is no conflict; where `lsof` cannot name the
    listener, a running job is given the benefit of the doubt and the readiness wait (with
    the log) speaks. Without a running job anything on the port is somebody else's."""
    listen_port = port(root_env)
    # Looked up at call time, so a test that replaces port_free reaches it here.
    if (free or port_free)(listen_port):
        return None
    holders = listeners(listen_port, run=run)
    if own_pid is not None and (not holders or any(item.pid == own_pid for item in holders)):
        return None
    held = f" by {', '.join(item.describe() for item in holders)}" if holders else ""
    return (
        f"port {listen_port} on 127.0.0.1 (LOCALAI_EXT_PORT) is already in use{held}."
        " Stop that process, or choose another LOCALAI_EXT_PORT in the root .env and run"
        " 'papaia-ctl setup' and 'papaia-ctl start' again"
    )


def log_tail(home: Path, lines: int = LOG_TAIL_LINES) -> list[str]:
    """The last non-empty lines of the job's log; empty when there is none yet."""
    path = log_path(home)
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - _LOG_TAIL_BYTES))
            data = handle.read()
    except OSError:
        return []
    text = data.decode("utf-8", errors="replace")
    return [line.rstrip() for line in text.splitlines() if line.strip()][-lines:]


def backend_downloaded(home: Path) -> bool:
    """Whether the Metal backend is on disk, i.e. the first start's download is over."""
    try:
        return any((home / "backends").iterdir())
    except OSError:
        return False


# ── protected folders ───────────────────────────────────────────────────────

# Folders macOS guards with its privacy controls (TCC). A launchd job has no app a prompt
# could be shown for, so access below them may be denied.
PROTECTED_FOLDERS = ("Documents", "Desktop", "Downloads")


def protected_folder(home: Path, *, user_home: Path | None = None) -> str | None:
    """`~/Documents`, `~/Desktop` or `~/Downloads` when `home` lies below one of them."""
    base = user_home if user_home is not None else Path.home()
    for name in PROTECTED_FOLDERS:
        try:
            home.relative_to(base / name)
        except ValueError:
            continue
        return f"~/{name}"
    return None


# ── launchd ─────────────────────────────────────────────────────────────────

LABEL_PREFIX = "de.fidonis.papaia"
READY_TIMEOUT_SECONDS = 60
THROTTLE_SECONDS = 10
LAUNCHCTL_TIMEOUT_SECONDS = 60
UNLOAD_WAIT_SECONDS = 10
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def label(project: str) -> str:
    """One job per installation: the project name keeps several on one Mac apart."""
    name = f"{LABEL_PREFIX}.{project}.localai"
    if not _LABEL_RE.match(project) or not _LABEL_RE.match(name):
        raise LaunchdError(f"COMPOSE_PROJECT_NAME {project!r} cannot name a launchd job")
    return name


def label_for(root_env: dict[str, str]) -> str:
    return label(root_env.get("COMPOSE_PROJECT_NAME", "").strip() or status.DEFAULT_PROJECT)


def plist_path(job_label: str, *, user_home: Path | None = None) -> Path:
    base = user_home if user_home is not None else Path.home()
    return base / "Library" / "LaunchAgents" / f"{job_label}.plist"


def log_path(home: Path) -> Path:
    return home / "logs" / "localai.log"


def plist_document(job_label: str, home: Path) -> dict:
    """The job: only the start script, so the key is in no plist. Restarted when it exits
    with an error (not after a clean exit), at most every THROTTLE_SECONDS."""
    log = str(log_path(home))
    return {
        "Label": job_label,
        "ProgramArguments": [str(script_path(home))],
        "WorkingDirectory": str(home),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": THROTTLE_SECONDS,
        "ProcessType": "Interactive",
        "StandardOutPath": log,
        "StandardErrorPath": log,
    }


def write_plist(path: Path, document: dict) -> bool:
    """Write the plist; True when its content changed."""
    content = plistlib.dumps(document, sort_keys=True).decode("utf-8")
    if _read_text(path) == content:
        return False
    common.atomic_write(path, content)
    return True


def launchd_host(*, system: str | None = None) -> tuple[bool, str]:
    """(available, why not): launchctl of the logged-in user, i.e. a Mac, not a container.

    Looser than host_supported: stopping and removing a job must not depend on Docker
    Desktop answering."""
    if common.in_container():
        return False, "papaia-ctl runs inside a container here, not on the Mac"
    system = system if system is not None else platform.system()
    if system != "Darwin":
        return False, f"launchd exists on macOS only (this is {system})"
    return True, ""


def domain(uid: int | None = None) -> str:
    return f"gui/{os.getuid() if uid is None else uid}"


def service_target(job_label: str, uid: int | None = None) -> str:
    return f"{domain(uid)}/{job_label}"


@dataclass(frozen=True)
class JobState:
    loaded: bool
    # launchd's word for it: "running", "not running", "spawn scheduled", ...
    state: str | None = None
    pid: int | None = None
    last_exit: str | None = None

    @property
    def running(self) -> bool:
        return self.state == "running"

    def to_dict(self) -> dict:
        return {
            "loaded": self.loaded,
            "state": self.state,
            "pid": self.pid,
            "last_exit": self.last_exit,
        }


# The top level of `launchctl print`: one tab, `key = value`. Nested blocks have more tabs.
_PRINT_LINE = re.compile(r"^\t([a-z][a-z ]*?) = (.*)$")


def parse_print(text: str) -> JobState:
    """The state of a loaded job from `launchctl print gui/<uid>/<label>`."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        match = _PRINT_LINE.match(line)
        if match and match.group(1) not in fields:
            fields[match.group(1)] = match.group(2).strip()
    pid = fields.get("pid", "")
    return JobState(
        loaded=True,
        state=fields.get("state"),
        pid=int(pid) if pid.isdigit() else None,
        last_exit=fields.get("last exit code"),
    )


def _runner(run: status.Runner | None) -> status.Runner:
    # Looked up at call time, so a test that replaces status.run_command reaches it here.
    return run or status.run_command


def _launchctl(run: status.Runner, *argv: str) -> status.CommandResult:
    result = run(["launchctl", *argv], LAUNCHCTL_TIMEOUT_SECONDS)
    if result.returncode == 127:
        raise LaunchdError("launchctl was not found on PATH")
    return result


def _failure(argv: tuple[str, ...], result: status.CommandResult) -> LaunchdError:
    said = status.first_line(result.stderr) or status.first_line(result.stdout)
    return LaunchdError(
        f"launchctl {' '.join(argv)} failed (exit {result.returncode})"
        + (f": {said}" if said else "")
    )


def _must(run: status.Runner, *argv: str) -> None:
    result = _launchctl(run, *argv)
    if result.returncode != 0:
        raise _failure(argv, result)


def state(job_label: str, *, run: status.Runner | None = None, uid: int | None = None) -> JobState:
    """Loaded or not, and if so its state and pid. `launchctl print` fails for a job that
    is not loaded."""
    result = _launchctl(_runner(run), "print", service_target(job_label, uid))
    if result.returncode != 0:
        return JobState(loaded=False)
    return parse_print(result.stdout)


def _wait_unloaded(
    job_label: str, run: status.Runner, uid: int | None, sleep: Callable[[float], None]
) -> None:
    """bootout returns before launchd has let go of the job, and a bootstrap in that
    moment fails; wait until `print` no longer finds it."""
    for _ in range(UNLOAD_WAIT_SECONDS * 2):
        if not state(job_label, run=run, uid=uid).loaded:
            return
        sleep(0.5)
    raise LaunchdError(f"{job_label} was still loaded {UNLOAD_WAIT_SECONDS} s after bootout")


def _bootout(
    job_label: str, run: status.Runner, uid: int | None, sleep: Callable[[float], None]
) -> bool:
    """Unload the job; False when it was not loaded. A "not loaded" error is no error."""
    if not state(job_label, run=run, uid=uid).loaded:
        return False
    argv = ("bootout", service_target(job_label, uid))
    result = _launchctl(run, *argv)
    if result.returncode != 0 and state(job_label, run=run, uid=uid).loaded:
        raise _failure(argv, result)
    _wait_unloaded(job_label, run, uid, sleep)
    return True


@dataclass(frozen=True)
class StartResult:
    # "loaded" (bootstrapped, RunAtLoad starts it), "restarted", "started" (was loaded but
    # not running) or "running" (left alone).
    action: str
    plist: Path
    log: Path


def start_job(
    home: Path,
    job_label: str,
    plist: Path,
    *,
    restart: bool = False,
    run: status.Runner | None = None,
    uid: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> StartResult:
    """Enable the job, write its plist and load it; restart it when `restart` (a new
    binary, start script or key) or when an earlier restart is still pending. A changed
    plist is only read by a new bootstrap, so a loaded job with a changed plist is unloaded
    first. The pending marker goes once launchd has started a new process; a failing
    launchctl call keeps it for the next `start`."""
    run = _runner(run)
    restart = restart or restart_pending(home)
    common.ensure_dir(log_path(home).parent)
    plist_changed = write_plist(plist, plist_document(job_label, home))
    target = service_target(job_label, uid)
    # Before bootstrap: launchd refuses to load a disabled job, and `stop` disables it.
    _must(run, "enable", target)
    loaded = state(job_label, run=run, uid=uid).loaded
    if loaded and plist_changed:
        _bootout(job_label, run, uid, sleep)
        loaded = False
    if not loaded:
        _must(run, "bootstrap", domain(uid), str(plist))
        clear_restart_pending(home)
        return StartResult("loaded", plist, log_path(home))
    if restart:
        _must(run, "kickstart", "-k", target)
        clear_restart_pending(home)
        return StartResult("restarted", plist, log_path(home))
    if not state(job_label, run=run, uid=uid).running:
        _must(run, "kickstart", target)
        return StartResult("started", plist, log_path(home))
    return StartResult("running", plist, log_path(home))


def stop_job(
    job_label: str,
    *,
    run: status.Runner | None = None,
    uid: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Unload and disable the job; True when it was loaded. Without `disable` launchd
    would load it again at the next login although the stack is stopped."""
    run = _runner(run)
    was_loaded = _bootout(job_label, run, uid, sleep)
    _must(run, "disable", service_target(job_label, uid))
    return was_loaded


# What LocalAI downloads and writes for itself; the model files come from the init job.
DATA_DIRS = ("models", "backends")
# LocalAI's own state below its working directory: data/ and configuration/ since v4.7,
# cache/ (gallery index, VRAM estimates) and downloading/ since v4.12; docker/ is the empty
# registry configuration of the start script.
_STATE_DIRS = ("logs", "data", "configuration", "cache", "downloading", "docker")


def purge_data(home: Path) -> list[Path]:
    """Delete the models and backends of the installation. Returns what was removed."""
    removed = []
    for name in DATA_DIRS:
        path = home / name
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
            removed.append(path)
    return removed


def uninstall(
    home: Path,
    job_label: str,
    plist: Path,
    *,
    purge: bool = False,
    run: status.Runner | None = None,
    uid: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[Path]:
    """Stop the job and remove the plist, the start script and `bin/`; with `purge` also
    the models, the backends, the logs and LocalAI's own state, and the directory itself
    when nothing else is left in it. Returns what was removed."""
    stop_job(job_label, run=run, uid=uid, sleep=sleep)
    removed: list[Path] = []
    for path in (plist, script_path(home), fingerprint_path(home), restart_marker_path(home)):
        if path.is_file():
            path.unlink()
            removed.append(path)
    targets = ["bin", *(DATA_DIRS + _STATE_DIRS if purge else ())]
    for name in targets:
        path = home / name
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
            removed.append(path)
    if purge:
        for directory in (home, home.parent):
            try:
                directory.rmdir()
            except OSError:
                break
            removed.append(directory)
    return removed

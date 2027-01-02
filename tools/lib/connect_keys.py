"""The key service of the connection registry (profile `connect-keyservice`, ADR 0062).

The registry's key provider `openbao` keeps the master key of its credentials and the key of
its journal marks in the Transit engine of an OpenBao server. The profile runs that server
next to the registry (src/infra/connect/docker-compose.yml, `connect-keyservice`) on a network
of its own, with a certificate of the platform PKI, and wires the registry to it:

- `setup --connect-key-service` switches the profile on and sets the three variables the
  pinned registry image reads for the provider (`CONNECT_KEY_PROVIDER`, `CONNECT_OPENBAO_URL`,
  `CONNECT_OPENBAO_TOKEN_FILE`). It refuses on an installation whose registry has already
  started with key files: the registry cannot change its provider over stored data.
- the generated override `docker-compose.connect-keyservice.override.yml` puts the registry
  on the key network, mounts the volume with its token file, and gives it a CA file that holds
  the platform CA next to the local CA it already trusts.
- `papaia-ctl connect-keys init|unseal|status|bootstrap|renew` are the operator's commands.
  They run `bao` in the key service's container (`docker exec`): the address is the name of
  the certificate and nothing is published, so the host has no other way in. A key share or a
  token never appears on a command line, in a file of the core or in a log: shares are read
  without echo and handed over on standard input, a token goes in through the environment of
  the `docker exec` process, and the only tokens at rest are the registry's (in the volume
  `connect-keyservice-token`, mode 0400, readable by the registry's user only) and the
  recovery token (below, in the configuration folder, mode 0600).

OpenBao starts a root-token generation only for an authenticated caller. So that the
operators can still get a root token once the initial one is revoked, `bootstrap` makes one
more token, the recovery token, that may start and finish that generation and nothing else;
finishing takes a quorum of the key shares, so the token alone opens nothing.

The pinned registry image does not renew its token. The core does: `connect-keys renew`, and
the check `core/key-service` (docs/alerting.md), which also tells when the store has been
sealed for too long and when a token is about to lapse.
"""

from __future__ import annotations

import base64
import getpass
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from . import common, edge_pki, edge_reach, images

PROFILE = "connect-keyservice"
REGISTRY_PROFILE = "connect"
SERVICE = "connect-keyservice"
REGISTRY = "connect"
COMPOSE_REL = Path("src/infra/connect/docker-compose.yml")
POLICY_DIR_REL = Path("src/infra/connect/keyservice/policies")

NETWORK = "papaia-connect-keys-net"
OVERRIDE = "docker-compose.connect-keyservice.override.yml"
ADDRESS = "https://connect-keyservice:8200"
TOKEN_VOLUME = "connect-keyservice-token"
DATA_VOLUME = "connect-keyservice"
# The registry's volumes whose existence says it ran with key files.
REGISTRY_VOLUMES = ("connect-db", "connect-keys")
TOKEN_DIR = "/run/papaia/keys"
TOKEN_NAME = "registry.token"  # noqa: S105 - a file name, not a secret
TOKEN_PATH = f"{TOKEN_DIR}/{TOKEN_NAME}"
REGISTRY_UID = 10001
TRUST_MOUNT = "/run/papaia/key-trust"
TRUST_DIR = Path("infra") / "connect" / "key-trust"
LOCAL_CA = Path("certs") / "local-ca.crt"
PLATFORM_CA = Path("certs") / "trust" / "ca-bundle.pem"
RECOVERY_DIR = Path("infra") / "connect" / "keyservice"
RECOVERY_FILE = "recovery.token"
STATE_REL = Path("state") / "connect-keyservice.json"
CONNECT_ENV = Path("infra") / "connect" / ".env"

MOUNT = "transit"
MASTER_KEY = "papaia-connect"
JOURNAL_KEY = "papaia-connect-journal"
POLICY_REGISTRY = "connect-registry"
POLICY_RECOVERY = "connect-recovery"

DEFAULT_SHARES = 5
DEFAULT_THRESHOLD = 3
MAX_SHARES = 10
# OpenBao caps the period of a token at the maximum lease of its token store, 32 days unless
# tuned; `bootstrap` raises it to the longest period below. The core renews both tokens once a
# third of their period is left. The registry's token lapses after 30 days without a renewal,
# the recovery token, which must outlive a restore point, after a year.
PERIOD_HOURS = {"registry": 720, "recovery": 8760}
MAX_LEASE_HOURS = max(PERIOD_HOURS.values())
MAX_LEASE_SECONDS = MAX_LEASE_HOURS * 3600
DEFAULT_SEALED_MINUTES = 15
DEFAULT_TOKEN_WARN_DAYS = 7
SEALED_MINUTES_KEY = "CONNECT_KEYSERVICE_SEALED_MINUTES"
TOKEN_WARN_DAYS_KEY = "CONNECT_KEYSERVICE_TOKEN_WARN_DAYS"  # noqa: S105 - a variable name

PROVIDER_KEY = "CONNECT_KEY_PROVIDER"
URL_KEY = "CONNECT_OPENBAO_URL"
TOKEN_FILE_KEY = "CONNECT_OPENBAO_TOKEN_FILE"  # noqa: S105 - a variable name
PROVIDER = "openbao"

DOCKER_TIMEOUT = 60
BAO_TIMEOUT = 120

STATE_OFF = "off"
STATE_STOPPED = "stopped"
STATE_UNREACHABLE = "unreachable"
STATE_UNINITIALISED = "uninitialised"
STATE_SEALED = "sealed"
STATE_UNSEALED = "unsealed"

Runner = Callable[..., subprocess.CompletedProcess]
Ask = Callable[[str], str]

_SHARE_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,512}")
_CONTAINER_RE = re.compile(r"[0-9a-f]{12,64}")
_ACCESSOR_RE = re.compile(r"[A-Za-z0-9._-]{8,128}")


class KeyServiceError(Exception):
    """The key service cannot do what was asked; the message says what to do."""


@dataclass(frozen=True)
class Status:
    state: str
    threshold: int = 0
    shares: int = 0
    progress: int = 0

    @property
    def line(self) -> str:
        return describe(self)


# ─── what is on ──────────────────────────────────────────────────────────


def _profiles(config_dir: Path) -> set[str]:
    return common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))


def enabled(config_dir: Path) -> bool:
    """Whether the profile runs on this host (it needs the registry's profile too)."""
    profiles = _profiles(config_dir)
    return PROFILE in profiles and REGISTRY_PROFILE in profiles


def project_of(config_dir: Path) -> str:
    env = common.parse_env_file(Path(config_dir) / ".env")
    return env.get("COMPOSE_PROJECT_NAME") or env.get("PAPAIA_PROJECT") or "papaia"


def image_ref(repo_root: Path) -> str:
    """The pinned image of the key service, as the compose file names it."""
    doc = yaml.safe_load((Path(repo_root) / COMPOSE_REL).read_text(encoding="utf-8")) or {}
    image = ((doc.get("services") or {}).get(SERVICE) or {}).get("image")
    if not isinstance(image, str) or "@sha256:" not in image:
        raise KeyServiceError(f"{COMPOSE_REL}: the service {SERVICE} has no pinned image")
    return image


# ─── setup ───────────────────────────────────────────────────────────────


def _volume_names(project: str, run: Runner) -> set[str]:
    try:
        found = run(
            ["docker", "volume", "ls", "-q"],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyServiceError(f"docker did not answer: {exc}") from None
    if found.returncode != 0:
        raise KeyServiceError("docker does not list the volumes of this host")
    prefix = f"{project}_"
    return {n for n in found.stdout.split() if n.startswith(prefix)}


def registry_volumes_present(project: str, run: Runner = subprocess.run) -> list[str]:
    """The volumes of the registry that exist on this host: its database and its key files.
    The registry creates both on its first start, so either one says it has run with the
    provider `file` (and may hold credentials sealed with key files)."""
    present = _volume_names(project, run)
    return [v for v in REGISTRY_VOLUMES if f"{project}_{v}" in present]


def refuse_existing_data(project: str, run: Runner = subprocess.run) -> None:
    """Raise when the key service must not be switched on: the registry has run with key
    files. The registry aborts with "keys missing" when credentials sealed with them are
    stored and its provider changes, and the core cannot look into its database. A store that
    an earlier run of this profile initialised is no such case (its own volume exists)."""
    present = _volume_names(project, run)
    if f"{project}_{DATA_VOLUME}" in present:
        return
    found = [v for v in REGISTRY_VOLUMES if f"{project}_{v}" in present]
    if found:
        raise KeyServiceError(
            f"the registry has already run on this host with key files (volume "
            f"{', '.join(f'{project}_{v}' for v in found)}); it cannot change its key provider "
            "over stored data. The key service is for a new installation: remove the "
            "registry's volumes first ('papaia-ctl stop', then 'docker volume rm' for the "
            "volumes named; this deletes its data), or keep the key files"
        )


def refuse_switch_off(project: str, run: Runner = subprocess.run) -> None:
    """Raise when the profile is switched off while its store exists: the registry would
    fall back to key files and could not open what the store's key sealed."""
    if f"{project}_{DATA_VOLUME}" in _volume_names(project, run):
        raise KeyServiceError(
            "the key service holds the keys of the registry's credentials; without it the "
            "registry cannot open them. Switching it off is refused while its store exists "
            "('papaia-ctl uninstall --clean-up' removes the store and the registry's data)"
        )


def provider_conflict(connect_env: dict[str, str]) -> str | None:
    """Why the key provider cannot be set: the operator chose another one than `file`."""
    current = connect_env.get(PROVIDER_KEY, "").strip()
    if current not in ("", "file", PROVIDER):
        return (
            f"{PROVIDER_KEY} is {current}; the key service serves the provider {PROVIDER}. "
            "Set it back to file (or empty) first."
        )
    return None


def settings() -> dict[str, str]:
    """What the registry reads when the profile is on, in infra/connect/.env."""
    return {PROVIDER_KEY: PROVIDER, URL_KEY: ADDRESS, TOKEN_FILE_KEY: TOKEN_PATH}


# ─── override and trust ─────────────────────────────────────────────────


IMAGE_ROOTS = "image-roots.pem"
IMAGE_ROOTS_FROM = "image-roots.from"
_IMAGE_ROOTS_PATH = "/etc/ssl/certs/ca-certificates.crt"
_PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")


def _external_provider(root: dict[str, str]) -> bool:
    return root.get("AUTH_PROVIDER", "internal_keycloak") == "external_oidc"


def registry_image(repo_root: Path) -> str:
    doc = yaml.safe_load((Path(repo_root) / COMPOSE_REL).read_text(encoding="utf-8")) or {}
    image = ((doc.get("services") or {}).get(REGISTRY) or {}).get("image")
    if not isinstance(image, str) or "@sha256:" not in image:
        raise KeyServiceError(f"{COMPOSE_REL}: the service {REGISTRY} has no pinned image")
    return image


MAX_ROOTS_BYTES = 1024 * 1024
MAX_ROOTS_BLOCKS = 400


def validated_roots(text: str) -> str:
    """The certificates of `text` as PEM, or KeyServiceError. Only certificates of certificate
    authorities become a trust file: the output is bounded (1 MiB, 400 blocks), nothing but PEM
    certificate blocks may be in it, and every block must parse as an X.509 certificate (the
    core's own reading of a CA bundle, lib/pki.py) that says CA:TRUE. One block that fails
    refuses the whole output: a leaf certificate, a key or text in a trust file widens what the
    registry accepts."""
    from . import pki

    if len(text.encode("utf-8", "replace")) > MAX_ROOTS_BYTES:
        raise KeyServiceError(
            f"the roots of the registry's image are larger than {MAX_ROOTS_BYTES} bytes"
        )
    if "PRIVATE KEY" in text:
        raise KeyServiceError("the roots of the registry's image hold a private key")
    blocks = [m.group(0) for m in _PEM_BLOCK.finditer(text)]
    if not blocks:
        raise KeyServiceError("the roots of the registry's image hold no certificate")
    if len(blocks) > MAX_ROOTS_BLOCKS:
        raise KeyServiceError(
            f"the roots of the registry's image hold {len(blocks)} blocks, "
            f"more than {MAX_ROOTS_BLOCKS}"
        )
    if _PEM_BLOCK.sub("", text).strip():
        raise KeyServiceError(
            "the roots of the registry's image hold something else than certificates"
        )
    clean = []
    for number, block in enumerate(blocks, 1):
        pem = "\n".join(line.strip() for line in block.splitlines() if line.strip()) + "\n"
        try:
            pki._openssl(["x509", "-noout"], stdin=pem)
            is_ca = pki._is_ca(pem)
        except pki.PkiError:
            raise KeyServiceError(
                f"block {number} of the roots of the registry's image is not a certificate"
            ) from None
        if not is_ca:
            raise KeyServiceError(
                f"block {number} of the roots of the registry's image is not a CA certificate"
            )
        clean.append(pem)
    return "".join(clean)


def pull_registry_image(repo_root: Path, run: Runner = subprocess.run) -> bool:
    """The pinned registry image on this host. `start` pulls the images of the core only at
    `up`, after the certificates are issued, and the CA file of an external provider needs the
    image before: so the preparation before `up` pulls it, by digest, as it does for the key
    service's image. True when it is there."""
    try:
        image = registry_image(repo_root)
        done = run(["docker", "pull", "--quiet", image], capture_output=True, text=True,
                   timeout=600, check=False)  # fmt: skip
    except (KeyServiceError, OSError, subprocess.TimeoutExpired, yaml.YAMLError):
        return False
    return done.returncode == 0


def image_roots(config_dir: Path, repo_root: Path, run: Runner = subprocess.run) -> str | None:
    """The public roots of the registry's own image. With an external identity provider the
    registry trusts the system roots of its image, and `SSL_CERT_FILE` replaces them, so the
    file it is given must hold them again. The core cannot read another image's file system,
    so a throw-away container of the pinned registry image prints it, once per image: the
    result is validated (`validated_roots`) and kept next to the trust file together with the
    image it came from. The container never pulls: an image that is not on this host yet gives
    None (`start` pulls it, see `pull_registry_image`). None too when Docker cannot run it.
    KeyServiceError when what it printed is no list of CA certificates; nothing is written then."""
    folder = Path(config_dir) / TRUST_DIR
    try:
        image = registry_image(repo_root)
    except (KeyServiceError, OSError, yaml.YAMLError):
        return None
    kept, stamp = folder / IMAGE_ROOTS, folder / IMAGE_ROOTS_FROM
    try:
        if stamp.read_text(encoding="utf-8").strip() == image:
            return kept.read_text(encoding="utf-8")
    except OSError:
        pass
    try:
        done = run(
            ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
             "--user", f"{REGISTRY_UID}:{REGISTRY_UID}", "--entrypoint", "cat", image,
             _IMAGE_ROOTS_PATH],
            capture_output=True, text=True, timeout=300, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    text = validated_roots(done.stdout or "")
    common.ensure_dir(folder)
    os.chmod(folder, 0o755)
    common.atomic_write(kept, text)
    common.atomic_write(stamp, image + "\n")
    return text


def _trust_parts(
    config_dir: Path, root: dict[str, str], repo_root: Path, run: Runner
) -> list[str] | None:
    """What the registry trusts besides the platform CA, as PEM text, or None until it can
    be told. Bundled identity provider: the bundle of the edge CA where the provider is a
    name on the bundled proxy (lib/edge_reach.py), else the local CA of the bundled Keycloak.
    External provider: the public roots of the registry's image; a private CA of the provider
    is a company root in the platform's trust bundle (`setup --ca-bundle`, docs/pki.md), which
    is read below either way."""
    if _external_provider(root):
        roots = image_roots(config_dir, repo_root, run)
        return None if roots is None else [roots]
    if edge_reach.issuer_host(root) and edge_pki.enabled(config_dir, root):
        base = edge_pki.trust_bundle_path(config_dir)
    else:
        base = config_dir / LOCAL_CA
    try:
        return [base.read_text(encoding="utf-8").strip() + "\n"]
    except (OSError, UnicodeDecodeError):
        return None


def write_trust(
    config_dir: Path, repo_root: Path | None = None, run: Runner = subprocess.run
) -> Path | None:
    """The CA file of the registry while the key service runs: what it trusts already for
    the identity provider, and the platform CA (with the company roots) of the key service's
    certificate. The registry's HTTP client has one file (SSL_CERT_FILE) for both, and this
    override is the only one that sets it for the registry (lib/edge_reach.py and the
    override of an external provider leave it alone meanwhile). None until the files exist."""
    config_dir = Path(config_dir)
    repo_root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
    root = common.parse_env_file(config_dir / ".env")
    try:
        parts = _trust_parts(config_dir, root, repo_root, run)
    except KeyServiceError as exc:
        print(f"WARNING: the registry's CA file was not written: {exc}", file=sys.stderr)
        return None
    if parts is None:
        return None
    try:
        parts.append((config_dir / PLATFORM_CA).read_text(encoding="utf-8").strip() + "\n")
    except (OSError, UnicodeDecodeError):
        return None
    path = config_dir / TRUST_DIR / "ca.pem"
    text = "".join(parts)
    folder = path.parent
    common.ensure_dir(folder)
    os.chmod(folder, 0o755)  # read by the registry's user, whatever the umask of this run
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return path
    common.atomic_write(path, text)
    return path


def override(config_dir: Path) -> dict | None:
    """The override for this host; None while the profile is off."""
    config_dir = Path(config_dir)
    if not enabled(config_dir):
        return None
    return {
        # Declared here and not in the compose file: the volume holds a credential that no
        # backup takes, and a volume of the compose file shows in the manifest of every backup.
        "volumes": {TOKEN_VOLUME: {}},
        "services": {
            REGISTRY: {
                "networks": {NETWORK: {}},
                "volumes": [
                    f"{TOKEN_VOLUME}:{TOKEN_DIR}:ro",
                    f"{config_dir / TRUST_DIR}:{TRUST_MOUNT}:ro",
                ],
                "environment": {"SSL_CERT_FILE": f"{TRUST_MOUNT}/ca.pem"},
            },
        },
    }


def generate_override(config_dir: Path) -> Path | None:
    """Write or remove the override; returns its path while it exists."""
    config_dir = Path(config_dir)
    path = config_dir / "overrides" / OVERRIDE
    doc = override(config_dir)
    if doc is None:
        path.unlink(missing_ok=True)
        return None
    (config_dir / TRUST_DIR).mkdir(parents=True, exist_ok=True)
    write_trust(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, common.generated_override_text(doc))
    return path


# ─── state ───────────────────────────────────────────────────────────────


def _state_path(config_dir: Path) -> Path:
    return Path(config_dir) / STATE_REL


def read_state(config_dir: Path) -> dict[str, Any]:
    try:
        doc = json.loads(_state_path(config_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write_state(config_dir: Path, state: dict[str, Any]) -> None:
    path = _state_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, json.dumps(state, indent=2, sort_keys=True) + "\n")


def _now() -> float:
    return time.time()


def _stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_stamp(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        ).timestamp()
    except ValueError:
        return None


def observe(config_dir: Path, status: Status, *, now: float | None = None) -> dict[str, Any]:
    """Keep the moment the store was first seen sealed; cleared once it is not."""
    state = read_state(config_dir)
    moment = _now() if now is None else now
    sealed = status.state in (STATE_SEALED, STATE_UNINITIALISED)
    if sealed and not state.get("sealed_since"):
        state["sealed_since"] = _stamp(moment)
    elif not sealed and status.state == STATE_UNSEALED:
        state.pop("sealed_since", None)
    else:
        return state
    write_state(config_dir, state)
    return state


# ─── talking to the key service ─────────────────────────────────────────


def _container(project: str, service: str, run: Runner) -> str | None:
    try:
        found = run(
            [
                "docker", "ps", "-q",
                "--filter", f"label=com.docker.compose.project={project}",
                "--filter", f"label=com.docker.compose.service={service}",
                "--filter", "label=com.docker.compose.oneoff=False",
                "--filter", "status=running",
            ],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyServiceError(f"docker did not answer: {exc}") from None
    if found.returncode != 0:
        raise KeyServiceError("docker does not list the containers of this host")
    ids = found.stdout.split()
    if len(ids) != 1 or not _CONTAINER_RE.fullmatch(ids[0]):
        return None
    return ids[0]


class Bao:
    """`bao` run in the container of the key service. One instance is one command's view."""

    def __init__(self, container: str, run: Runner = subprocess.run) -> None:
        self.container = container
        self.run = run

    def call(
        self, args: list[str], *, stdin: str | None = None, token: str | None = None
    ) -> subprocess.CompletedProcess:
        """Returns the finished process. A token goes in through the environment of the
        `docker exec` process (`-e BAO_TOKEN` takes the value from there, never from the
        command line); standard input carries a share or a request body."""
        argv = ["docker", "exec", "-i"]
        env = dict(os.environ)
        env.pop("BAO_TOKEN", None)
        if token is not None:
            argv += ["-e", "BAO_TOKEN"]
            env["BAO_TOKEN"] = token
        argv += [self.container, "bao", *args]
        try:
            return self.run(
                argv, input=stdin, capture_output=True, text=True,
                timeout=BAO_TIMEOUT, check=False, env=env,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise KeyServiceError(f"the key service did not answer: {type(exc).__name__}") from None

    def json(
        self, args: list[str], *, stdin: str | None = None, token: str | None = None,
        ok: tuple[int, ...] = (0,),
    ) -> Any:
        done = self.call(args, stdin=stdin, token=token)
        if done.returncode not in ok:
            raise KeyServiceError(_reason(done))
        try:
            return json.loads(done.stdout or "null")
        except ValueError:
            raise KeyServiceError("the key service answered with no JSON") from None

    def write(self, path: str, body: dict | None, *, token: str) -> Any:
        return self.json(
            ["write", "-format=json", path, "-"], stdin=json.dumps(body or {}), token=token
        )

    def read(self, path: str, *, token: str | None = None, missing_ok: bool = False) -> Any:
        done = self.call(["read", "-format=json", path], token=token)
        if done.returncode == 2 and missing_ok:  # noqa: PLR2004 - "no value found"
            return None
        if done.returncode != 0:
            raise KeyServiceError(_reason(done))
        try:
            return json.loads(done.stdout or "null")
        except ValueError:
            raise KeyServiceError("the key service answered with no JSON") from None


def _reason(done: subprocess.CompletedProcess) -> str:
    """The error line of a failed `bao`. It names a path or a status, never a value: the
    CLI prints errors of the API (`* permission denied`), not the request."""
    text = (done.stderr or done.stdout or "").strip().splitlines()
    for line in reversed(text):
        line = line.strip().lstrip("*").strip()
        if line:
            return line[:300]
    return f"exit {done.returncode}"


@dataclass
class Context:
    config_dir: Path
    repo_root: Path
    project: str
    run: Runner
    bao: Bao | None = None

    def container(self) -> str:
        found = _container(self.project, SERVICE, self.run)
        if found is None:
            raise KeyServiceError(
                "the key service does not run; start it with 'papaia-ctl start' and run the "
                "command again"
            )
        return found


def context(config_dir: Path, repo_root: Path, *, run: Runner = subprocess.run) -> Context:
    config_dir = Path(config_dir)
    if not enabled(config_dir):
        raise KeyServiceError(
            "the key service is not switched on; switch it on with "
            "'papaia-ctl setup --connect --connect-key-service' (new installations only)"
        )
    ctx = Context(config_dir, Path(repo_root), project_of(config_dir), run)
    ctx.bao = Bao(ctx.container(), run)
    return ctx


# ─── status ──────────────────────────────────────────────────────────────


def _seal_status(bao: Bao) -> dict:
    body = bao.read("sys/seal-status")
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or not isinstance(data.get("sealed"), bool):
        raise KeyServiceError("the key service answered without a seal status")
    return data


def status_of(ctx: Context) -> Status:
    assert ctx.bao is not None
    data = _seal_status(ctx.bao)
    shares, threshold = int(data.get("n") or 0), int(data.get("t") or 0)
    progress = int(data.get("progress") or 0)
    if not data.get("initialized"):
        return Status(STATE_UNINITIALISED)
    if data["sealed"]:
        return Status(STATE_SEALED, threshold, shares, progress)
    return Status(STATE_UNSEALED, threshold, shares)


def probe(config_dir: Path, repo_root: Path, *, run: Runner = subprocess.run) -> Status:
    """The state of the key service without raising: off, stopped, unreachable or what it
    says about its seal. Keeps the moment it was first seen sealed."""
    config_dir = Path(config_dir)
    if not enabled(config_dir):
        return Status(STATE_OFF)
    project = project_of(config_dir)
    try:
        container = _container(project, SERVICE, run)
        if container is None:
            return Status(STATE_STOPPED)
        ctx = Context(config_dir, Path(repo_root), project, run, Bao(container, run))
        found = status_of(ctx)
    except KeyServiceError:
        return Status(STATE_UNREACHABLE)
    observe(config_dir, found)
    return found


def describe(status: Status) -> str:
    """One line for `start`, `doctor` and `connect-keys status`."""
    state = status.state
    if state == STATE_OFF:
        return "The key service is not switched on."
    if state == STATE_STOPPED:
        return "The key service does not run: 'papaia-ctl start' starts it."
    if state == STATE_UNREACHABLE:
        return "The key service does not answer: see 'papaia-ctl logs connect-keyservice'."
    if state == STATE_UNINITIALISED:
        return (
            "The key service is not initialised: 'papaia-ctl connect-keys init', then "
            "'unseal' and 'bootstrap'."
        )
    if state == STATE_SEALED:
        more = f" ({status.progress}/{status.threshold} shares given)" if status.progress else ""
        return (
            "The key service is SEALED: the registry cannot open credentials until it is "
            f"unsealed with 'papaia-ctl connect-keys unseal'{more}."
        )
    return "The key service is unsealed."


# ─── audit ───────────────────────────────────────────────────────────────


def _audit(config_dir: Path, event: str, detail: dict, *, failed: bool = False) -> None:
    """One row of the host's audit journal per state change. Counts and names only: no
    share, token or key."""
    row = images._row("connect-keys", event, detail, None)
    row["effect"] = "write"
    if failed:
        row["result"], row["error_code"] = "failed", event
    images.append_audit(config_dir, row)


# ─── init ────────────────────────────────────────────────────────────────


def init(
    ctx: Context, *, shares: int = DEFAULT_SHARES, threshold: int = DEFAULT_THRESHOLD,
    out=None, interactive: bool = True,
) -> None:  # noqa: ANN001
    """Initialise an empty store and print the key shares and the initial root token once.

    They go to the terminal and nowhere else: the command refuses without one, writes
    neither to a file nor to the journal, and holds them in memory for the time it takes to
    print them. Refuses on an initialised store."""
    out = out if out is not None else sys.stdout
    assert ctx.bao is not None
    if not interactive:
        raise KeyServiceError(
            "init prints the key shares to the terminal once and needs one; run it in a terminal"
        )
    if not 1 <= threshold <= shares <= MAX_SHARES:
        raise KeyServiceError(
            f"--shares and --threshold must satisfy 1 <= threshold <= shares <= {MAX_SHARES}"
        )
    if threshold < 2 <= shares:  # noqa: PLR2004
        raise KeyServiceError("a threshold of 1 lets any single share holder open the store")
    current = status_of(ctx)
    if current.state != STATE_UNINITIALISED:
        raise KeyServiceError(
            "the key service is initialised already; init refuses to touch it. "
            "Its shares cannot be shown again."
        )
    result = ctx.bao.json([
        "operator", "init", f"-key-shares={shares}", f"-key-threshold={threshold}",
        "-format=json",
    ])
    keys = result.get("unseal_keys_b64") if isinstance(result, dict) else None
    root = result.get("root_token") if isinstance(result, dict) else None
    if not isinstance(keys, list) or len(keys) != shares or not isinstance(root, str):
        _audit(ctx.config_dir, "connect_keys_init", {"shares": shares}, failed=True)
        raise KeyServiceError("the key service answered init with something unexpected")
    # A new store starts a new state: what a wiped one left (tokens, dates) is no longer true.
    write_state(ctx.config_dir, {"initialised": True, "initialised_at": _stamp(_now())})
    _audit(ctx.config_dir, "connect_keys_init", {"shares": shares, "threshold": threshold})
    lines = [
        "",
        f"KEY SHARES: {shares} shares, any {threshold} of them unseal the key service.",
        "They are shown now and never again. Give one to each holder and have each write",
        "it down; nobody may hold two. Lost shares beyond the threshold mean lost keys:",
        "the registry's credentials could never be opened again.",
        "",
    ]
    lines += [f"  share {i}: {key}" for i, key in enumerate(keys, 1)]
    lines += [
        "",
        f"  initial root token: {root}",
        "",
        "The root token is for the next step only: 'papaia-ctl connect-keys unseal', then",
        "'papaia-ctl connect-keys bootstrap' asks for it and revokes it when it is done.",
        "Clear the terminal's scrollback now.",
        "",
    ]
    print("\n".join(lines), file=out, flush=True)


# ─── unseal ──────────────────────────────────────────────────────────────


def _hidden(prompt: str) -> str:
    return getpass.getpass(prompt)


def _take_share(ask: Ask, prompt: str) -> str | None:
    value = ask(prompt).strip()
    if not value:
        return None
    if not _SHARE_RE.fullmatch(value):
        raise KeyServiceError("that is not a key share (base64 text as init printed it)")
    return value


def unseal(ctx: Context, *, ask: Ask = _hidden, out=None) -> Status:  # noqa: ANN001
    """Read key shares from the terminal, one per prompt and without echo, until the store
    is unsealed. An empty answer stops. Idempotent: an unsealed store is left as it is."""
    out = out if out is not None else sys.stdout
    assert ctx.bao is not None
    current = status_of(ctx)
    if current.state == STATE_UNINITIALISED:
        raise KeyServiceError(
            "the key service is not initialised; run 'papaia-ctl connect-keys init'"
        )
    if current.state == STATE_UNSEALED:
        print("The key service is unsealed already.", file=out)
        observe(ctx.config_dir, current)
        return current
    given = 0
    while current.state == STATE_SEALED:
        needed = current.threshold - current.progress
        share = _take_share(ask, f"Key share ({needed} more needed, hidden; Enter stops): ")
        if share is None:
            print(f"Stopped. {describe(current)}", file=out)
            return current
        ctx.bao.json(["write", "-format=json", "sys/unseal", "-"], stdin=json.dumps({"key": share}))
        given += 1
        current = status_of(ctx)
        if current.state == STATE_SEALED:
            print(f"  accepted, {current.progress}/{current.threshold}", file=out)
    observe(ctx.config_dir, current)
    _audit(ctx.config_dir, "connect_keys_unsealed", {"shares_given": given})
    print("The key service is unsealed.", file=out)
    return current


# ─── tokens ──────────────────────────────────────────────────────────────


def _policy_text(ctx: Context, name: str) -> str:
    path = ctx.repo_root / POLICY_DIR_REL / f"{name}.hcl"
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyServiceError(f"{path} is not readable: {exc}") from None


def _lookup(bao: Bao, token: str) -> dict | None:
    done = bao.call(["token", "lookup", "-format=json"], token=token)
    if done.returncode != 0:
        return None
    try:
        data = (json.loads(done.stdout) or {}).get("data")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _expires_at(data: dict, now: float) -> float:
    ttl = data.get("ttl")
    return now + (int(ttl) if isinstance(ttl, int | float) and not isinstance(ttl, bool) else 0)


def _issue(bao: Bao, admin: str, policy: str, name: str, hours: int) -> tuple[str, str]:
    """A periodic token of `policy`, made without the default policy and as an orphan: the
    revocation of the root token that made it does not reach it. (token, accessor)."""
    made = bao.json([
        "token", "create", f"-policy={policy}", "-no-default-policy", "-orphan",
        f"-period={hours}h", f"-display-name={name}", "-format=json",
    ], token=admin)
    auth = made.get("auth") if isinstance(made, dict) else None
    token = auth.get("client_token") if isinstance(auth, dict) else None
    accessor = auth.get("accessor") if isinstance(auth, dict) else None
    if not isinstance(token, str) or not isinstance(accessor, str):
        raise KeyServiceError("the key service made no token")
    return token, accessor


def _writer_image(ctx: Context) -> str:
    return image_ref(ctx.repo_root)


PLACEHOLDER = "not-issued"  # no token: every call with it is refused

_WRITE_SCRIPT = (
    "set -eu; umask 277; cat > /t/.new; chown {uid}:{uid} /t/.new; "
    "mv -f /t/.new /t/" + TOKEN_NAME
)


def _ensure_token_volume(ctx: Context) -> str:
    """The volume of the registry's token, made as Compose makes it so that the registry's
    start finds its own volume."""
    volume = f"{ctx.project}_{TOKEN_VOLUME}"
    try:
        ctx.run(
            [
                "docker", "volume", "create",
                "--label", f"com.docker.compose.project={ctx.project}",
                "--label", f"com.docker.compose.volume={TOKEN_VOLUME}",
                volume,
            ],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        pass  # `docker run` makes it and names the failure
    return volume


def _write_registry_token(ctx: Context, token: str) -> None:
    """The token into the volume the registry mounts: a throw-away container of the key
    service's own image writes it (as root, for the one chown, with no other capability and
    no network), mode 0400 for the registry's user. The token goes in on standard input."""
    volume = _ensure_token_volume(ctx)
    argv = [
        "docker", "run", "--rm", "-i", "--network", "none", "--read-only",
        "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "CHOWN",
        "--security-opt", "no-new-privileges:true",
        "-v", f"{volume}:/t",
        "--entrypoint", "sh", _writer_image(ctx), "-c", _WRITE_SCRIPT.format(uid=REGISTRY_UID),
    ]  # fmt: skip
    try:
        done = ctx.run(
            argv, input=token, capture_output=True, text=True, timeout=DOCKER_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyServiceError(
            f"the token file could not be written: {type(exc).__name__}"
        ) from None
    if done.returncode != 0:
        raise KeyServiceError(f"the token file could not be written: {_reason(done)}")


def prepare(config_dir: Path, repo_root: Path, *, run: Runner = subprocess.run) -> bool:
    """Before `up`: the pinned registry reads its token file when it starts and stops
    without one, so an installation that has not been bootstrapped yet would restart it in a
    loop. A file with a placeholder lets it run: every operation that needs a key fails with
    its key error, as while the store is sealed, until `bootstrap` writes the token and
    restarts the registry. Nothing is written over an existing file. True when it wrote."""
    config_dir = Path(config_dir)
    if not enabled(config_dir):
        return False
    ctx = Context(config_dir, Path(repo_root), project_of(config_dir), run)
    if _external_provider(common.parse_env_file(config_dir / ".env")):
        # The CA file of an external provider holds the roots of the registry's image.
        if pull_registry_image(Path(repo_root), run):
            write_trust(config_dir, Path(repo_root), run)
    _ensure_token_volume(ctx)
    if _read_registry_token(ctx) is not None:
        return False
    _write_registry_token(ctx, PLACEHOLDER)
    return True


def _read_registry_token(ctx: Context) -> str | None:
    argv = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        f"--user={REGISTRY_UID}:{REGISTRY_UID}", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "-v", f"{ctx.project}_{TOKEN_VOLUME}:/t:ro",
        "--entrypoint", "cat", _writer_image(ctx), f"/t/{TOKEN_NAME}",
    ]  # fmt: skip
    try:
        done = ctx.run(
            argv, capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    token = (done.stdout or "").strip()
    return token if done.returncode == 0 and token else None


def _recovery_path(ctx: Context) -> Path:
    return ctx.config_dir / RECOVERY_DIR / RECOVERY_FILE


def _read_recovery(ctx: Context) -> str | None:
    try:
        text = _recovery_path(ctx).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def _write_recovery(ctx: Context, token: str) -> None:
    path = _recovery_path(ctx)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.new")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token + "\n")
    os.replace(tmp, path)


# ─── bootstrap ───────────────────────────────────────────────────────────


def _generate_root(ctx: Context, ask: Ask, out) -> str:  # noqa: ANN001
    """A root token from the recovery token and a quorum of the shares."""
    assert ctx.bao is not None
    bao = ctx.bao
    recovery = _read_recovery(ctx)
    if recovery is None or _lookup(bao, recovery) is None:
        raise KeyServiceError(
            "no root or admin token was given, and there is no valid recovery token to "
            "generate one. Give the initial root token (printed by init) when prompted; "
            "if it is gone, the store cannot be administered again"
        )
    done = bao.call(["operator", "generate-root", "-cancel"], token=recovery)
    del done  # nothing to cancel is no problem
    otp_run = bao.call(["operator", "generate-root", "-generate-otp"], token=recovery)
    otp = (otp_run.stdout or "").strip()
    if otp_run.returncode != 0 or not otp:
        raise KeyServiceError(f"no root token could be started: {_reason(otp_run)}")
    # The pad is a secret: it goes in on standard input, not as `-otp=` on a command line.
    started = bao.json(
        ["write", "-format=json", "sys/generate-root-token/attempt", "-"],
        stdin=json.dumps({"otp": otp}), token=recovery,
    )
    started = (started or {}).get("data", started) if isinstance(started, dict) else started
    nonce = started.get("nonce") if isinstance(started, dict) else None
    required = int((started or {}).get("required") or 0)
    if not isinstance(nonce, str) or required < 1:
        raise KeyServiceError("the key service answered the root token request with nothing usable")
    encoded = ""
    for _ in range(required):
        share = _take_share(ask, "Key share for the root token (hidden): ")
        if share is None:
            bao.call(["operator", "generate-root", "-cancel"], token=recovery)
            raise KeyServiceError("stopped; no root token was made")
        step = bao.json(
            ["operator", "generate-root", f"-nonce={nonce}", "-format=json", "-"],
            stdin=share + "\n", token=recovery,
        )
        if isinstance(step, dict) and step.get("complete"):
            encoded = str(step.get("encoded_token") or "")
    if not encoded:
        raise KeyServiceError("the key service did not complete the root token")
    raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
    token = bytes(a ^ b for a, b in zip(raw, otp.encode(), strict=False)).decode("ascii", "replace")
    print("A root token was generated for this step and is revoked at its end.", file=out)
    return token


def _ensure_mount(bao: Bao, admin: str) -> bool:
    mounts = bao.read("sys/mounts", token=admin)
    have = (mounts or {}).get("data") or {}
    if f"{MOUNT}/" in have:
        return False
    bao.write(f"sys/mounts/{MOUNT}", {"type": "transit"}, token=admin)
    return True


def _ensure_token_lease(bao: Bao, admin: str) -> bool:
    """The longest period a token may have: OpenBao caps it at the token store's maximum
    lease, 32 days by default."""
    body = bao.read("sys/auth/token/tune", token=admin)
    have = int(((body or {}).get("data") or {}).get("max_lease_ttl") or 0)
    if have >= MAX_LEASE_SECONDS:
        return False
    bao.write("sys/auth/token/tune", {"max_lease_ttl": f"{MAX_LEASE_HOURS}h"}, token=admin)
    return True


def _key_exists(bao: Bao, admin: str, name: str) -> dict | None:
    body = bao.read(f"{MOUNT}/keys/{name}", token=admin, missing_ok=True)
    return (body or {}).get("data") if body else None


def _ensure_key(bao: Bao, admin: str, name: str, body: dict, expect: dict) -> bool:
    """Create the key, or check that an existing one is what the registry needs: a key of
    another type or one that can be exported is a refusal, never silently accepted."""
    have = _key_exists(bao, admin, name)
    if have is None:
        bao.write(f"{MOUNT}/keys/{name}", body, token=admin)
        return True
    for field, wanted in expect.items():
        if have.get(field) != wanted:
            raise KeyServiceError(
                f"the key {name} exists, but its {field} is {have.get(field)!r}, not {wanted!r}; "
                "it is left as it is and the bootstrap stops"
            )
    return False


def bootstrap(
    ctx: Context, *, ask: Ask = _hidden, token_only: bool = False, keep_root: bool = False,
    rotate_recovery: bool = False, out=None,  # noqa: ANN001
) -> list[str]:
    """Make the unsealed store ready for the registry. Every step checks before it acts, so a
    repeated run changes nothing that is in place and repairs what is not; returns the steps
    that changed something. The admin token is asked for without echo, used and forgotten;
    left empty, a root token is generated with the recovery token and a quorum of shares,
    and revoked at the end. A root token that was used is revoked unless `keep_root`.
    `rotate_recovery` replaces the recovery token (after a backup that held it was lost):
    the old one is revoked and a new one issued, whether or not the old one is still valid."""
    out = out if out is not None else sys.stdout
    assert ctx.bao is not None
    bao = ctx.bao
    current = status_of(ctx)
    if current.state != STATE_UNSEALED:
        raise KeyServiceError(describe(current))
    admin = ask("Root or admin token (hidden; Enter generates one from key shares): ").strip()
    generated = False
    if not admin:
        admin = _generate_root(ctx, ask, out)
        generated = True
    info = _lookup(bao, admin)
    if info is None:
        raise KeyServiceError("the token was refused by the key service")
    is_root = "root" in (info.get("policies") or [])
    changed: list[str] = []
    not_revoked: list[str] = []
    state = read_state(ctx.config_dir)
    try:
        if not token_only:
            if _ensure_mount(bao, admin):
                changed.append(f"enabled the {MOUNT} engine")
            if _ensure_token_lease(bao, admin):
                changed.append("raised the longest period of a token")
            for name in (POLICY_REGISTRY, POLICY_RECOVERY):
                text = _policy_text(ctx, name)
                existing = bao.read(f"sys/policies/acl/{name}", token=admin, missing_ok=True)
                if ((existing or {}).get("data") or {}).get("policy") != text:
                    bao.write(f"sys/policies/acl/{name}", {"policy": text}, token=admin)
                    changed.append(f"wrote the policy {name}")
            if _ensure_key(
                bao, admin, MASTER_KEY,
                {"type": "aes256-gcm96", "derived": True, "exportable": False},
                {"type": "aes256-gcm96", "derived": True, "exportable": False},
            ):
                changed.append(f"created the key {MASTER_KEY}")
            if _ensure_key(
                bao, admin, JOURNAL_KEY, {"type": "hmac", "key_size": 48},
                {"type": "hmac", "exportable": False},
            ):
                changed.append(f"created the key {JOURNAL_KEY}")
        changed += _ensure_tokens(
            ctx, admin, state, token_only=token_only, rotate_recovery=rotate_recovery,
            failed=not_revoked,
        )
    finally:
        if is_root and (generated or not keep_root):
            revoke = bao.call(["token", "revoke", "-self"], token=admin)
            if revoke.returncode == 0:
                changed.append("revoked the root token")
                print("The root token is revoked.", file=out)
            else:
                print(
                    "WARNING: the root token could not be revoked; revoke it with "
                    "'bao token revoke -self' in the key service.", file=sys.stderr,
                )
    state["bootstrapped"] = True
    state["bootstrapped_at"] = _stamp(_now())
    write_state(ctx.config_dir, state)
    _audit(ctx.config_dir, "connect_keys_bootstrap",
           {"changed": len(changed), "token_only": token_only})
    if "issued the registry's service token" in changed:
        _restart_registry(ctx, out)
    for line in changed or ["nothing to change: the key service is ready"]:
        print(f"  {line}", file=out)
    if not_revoked:
        # The new token is in place and stays; the old one may still be valid.
        _audit(ctx.config_dir, "connect_keys_token_revoke_failed",
               {"tokens": len(not_revoked)}, failed=True)
        raise KeyServiceError(
            "the new token is in place, but the old one could not be revoked and may still "
            "be valid. Revoke it with a root token (let 'connect-keys bootstrap' generate one, "
            "or use the emergency path in docs/connect-keys.md): "
            + "; ".join(
                f"docker exec -i -e BAO_TOKEN <container {SERVICE}> bao token revoke -accessor {a}"
                for a in not_revoked
            )
        )
    return changed


def _restart_registry(ctx: Context, out) -> None:  # noqa: ANN001
    """The registry reads its token file once, at its start: a new token reaches it with a
    restart (the old one was revoked or is a placeholder)."""
    container = _container(ctx.project, REGISTRY, ctx.run)
    if container is None:
        print("The registry does not run; it reads its token when it starts.", file=out)
        return
    try:
        done = ctx.run(
            ["docker", "restart", "-t", "30", container],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT + 30, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        done = None
    if done is not None and done.returncode == 0:
        print("  restarted the registry: it reads its new token at its start", file=out)
        return
    print(
        "WARNING: the registry could not be restarted; it keeps the old token until it is: "
        "'papaia-ctl stop' and 'papaia-ctl start', or 'docker restart' of the container "
        f"{REGISTRY}.", file=sys.stderr,
    )


def _revoke_accessors(
    bao: Bao, admin: str, accessors: set, failed: list[str]
) -> None:
    """Revoke the tokens of `accessors`; the accessors whose revocation failed go to `failed`
    (an accessor is a name for a token, not a credential)."""
    for gone in sorted(a for a in accessors if isinstance(a, str) and _ACCESSOR_RE.fullmatch(a)):
        if bao.call(["token", "revoke", "-accessor", gone], token=admin).returncode != 0:
            failed.append(gone)


def _ensure_tokens(
    ctx: Context, admin: str, state: dict, *, token_only: bool, rotate_recovery: bool = False,
    failed: list[str] | None = None,
) -> list[str]:
    assert ctx.bao is not None
    bao = ctx.bao
    changed: list[str] = []
    now = _now()
    # The registry's token: kept while the registry's file holds a valid one.
    held = None if token_only else _read_registry_token(ctx)
    info = _lookup(bao, held) if held else None
    if info is None:
        old = (state.get("registry_token") or {}).get("accessor")
        token, accessor = _issue(
            bao, admin, POLICY_REGISTRY, "connect-registry", PERIOD_HOURS["registry"]
        )
        _write_registry_token(ctx, token)
        bad_registry: list[str] = []
        _revoke_accessors(bao, admin, {old}, bad_registry)
        if failed is not None:
            failed.extend(bad_registry)
        state["registry_token"] = {
            "accessor": accessor, "issued_at": _stamp(now),
            "expires_at": _stamp(now + PERIOD_HOURS["registry"] * 3600),
        }
        changed.append("issued the registry's service token")
        _audit(ctx.config_dir, "connect_keys_token_issued", {"token": "registry"})
    else:
        state.setdefault("registry_token", {})["expires_at"] = _stamp(_expires_at(info, now))
    # The recovery token: the door that the shares open once the root token is gone.
    recovery = _read_recovery(ctx)
    rinfo = _lookup(bao, recovery) if recovery else None
    if rinfo is None or rotate_recovery:
        old = {(state.get("recovery_token") or {}).get("accessor")}
        if rinfo is not None:
            old.add(rinfo.get("accessor"))
        token, accessor = _issue(
            bao, admin, POLICY_RECOVERY, "connect-recovery", PERIOD_HOURS["recovery"]
        )
        _write_recovery(ctx, token)
        bad: list[str] = []
        _revoke_accessors(bao, admin, old, bad)
        if failed is not None:
            failed.extend(bad)
        state["recovery_token"] = {
            "accessor": accessor,
            "expires_at": _stamp(now + PERIOD_HOURS["recovery"] * 3600),
        }
        if bad:
            changed.append("issued a new recovery token; the old one is NOT revoked")
        else:
            changed.append(
                "replaced the recovery token" if rotate_recovery else "issued the recovery token"
            )
        _audit(ctx.config_dir, "connect_keys_token_issued",
               {"token": "recovery", "rotated": bool(rotate_recovery)})
    else:
        state.setdefault("recovery_token", {})["expires_at"] = _stamp(_expires_at(rinfo, now))
    return changed


# ─── renew ───────────────────────────────────────────────────────────────


def renew(ctx: Context, *, force: bool = False, out=None) -> list[str]:  # noqa: ANN001
    """Renew the registry's token and the recovery token while they have less than a third
    of their period left (`force`: always). The pinned registry does not renew its token
    itself. Needs an unsealed store; returns what was renewed."""
    out = out if out is not None else sys.stdout
    assert ctx.bao is not None
    bao = ctx.bao
    current = status_of(ctx)
    if current.state != STATE_UNSEALED:
        raise KeyServiceError(describe(current))
    state = read_state(ctx.config_dir)
    renewed: list[str] = []
    now = _now()
    for label, token in (
        ("registry_token", _read_registry_token(ctx)),
        ("recovery_token", _read_recovery(ctx)),
    ):
        third = PERIOD_HOURS[label.split("_")[0]] * 3600 // 3
        if token is None:
            continue
        info = _lookup(bao, token)
        if info is None:
            state.setdefault(label, {})["expires_at"] = _stamp(now)
            continue
        ttl = info.get("ttl")
        left = int(ttl) if isinstance(ttl, int | float) and not isinstance(ttl, bool) else 0
        if force or left < third:
            done = bao.call(["token", "renew", "-format=json"], token=token)
            if done.returncode != 0:
                raise KeyServiceError(
                    f"the {label.split('_')[0]} token was not renewed: {_reason(done)}"
                )
            fresh = _lookup(bao, token) or {}
            state.setdefault(label, {})["expires_at"] = _stamp(_expires_at(fresh, now))
            renewed.append(label.split("_")[0])
        else:
            state.setdefault(label, {})["expires_at"] = _stamp(now + left)
    # The trace that `renewal_runs` reads: any scheduler whose run of `renew` succeeded renews.
    state["last_renew_run"] = _stamp(now)
    write_state(ctx.config_dir, state)
    if renewed:
        _audit(ctx.config_dir, "connect_keys_token_renewed", {"tokens": renewed})
    print(f"renewed: {', '.join(renewed) or 'nothing was due'}", file=out)
    return renewed


# ─── checks ──────────────────────────────────────────────────────────────


def _setting(config_dir: Path, key: str, default: int, low: int, high: int) -> int:
    env = common.parse_env_file(Path(config_dir) / CONNECT_ENV)
    raw = env.get(key, "").strip()
    return int(raw) if raw.isdigit() and low <= int(raw) <= high else default


RENEW_CHECK_STALE_SECONDS = 15 * 60


RENEW_RUN_STALE_SECONDS = 2 * 86400


def renewal_runs(config_dir: Path, now: float) -> bool:
    """Whether something renews the tokens regularly: the systemd timer of `checks timer
    enable` is active, `checks run` ran in the last 15 minutes, or a run of `connect-keys
    renew` (from cron, say) succeeded in the last two days; `renew` writes that time itself, so
    any scheduler that really renews counts. `start` renews too, but no operator restarts
    every month."""
    from . import checks, checks_timer

    ran = _parse_stamp(read_state(config_dir).get("last_renew_run"))
    if ran is not None and 0 <= now - ran <= RENEW_RUN_STALE_SECONDS:
        return True

    try:
        if checks_timer.state(project_of(config_dir)) == checks_timer.ACTIVE:
            return True
    except Exception:  # noqa: BLE001 - a host without systemd has no timer to ask
        pass
    last = checks.last_run(Path(config_dir))
    return last is not None and now - last.timestamp() <= RENEW_CHECK_STALE_SECONDS


def swap_state(
    proc: Path = Path("/proc/swaps"), sys_root: Path = Path("/sys")
) -> tuple[str, str]:
    """(state, text) of the host's swap as far as it can be seen: `off`, `encrypted` (every
    swap area is a dm-crypt device), `unencrypted` (one is a plain partition or device) or
    `unknown` (a swap file, or a host that does not show it, such as macOS). The service runs
    without mlock, so the memory that holds the unsealed keys may reach swap."""
    try:
        lines = Path(proc).read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return "unknown", "the host does not show its swap"
    areas = [line.split()[:2] for line in lines if line.strip()]
    if not areas:
        return "off", "no swap"
    verdicts = []
    for name, kind in areas:
        if kind != "partition":
            verdicts.append("unknown")
            continue
        device = os.path.realpath(name)
        uuid = Path(sys_root) / "block" / Path(device).name / "dm" / "uuid"
        try:
            crypt = uuid.read_text(encoding="utf-8").startswith("CRYPT-")
        except OSError:
            crypt = False
        verdicts.append("encrypted" if crypt else "unencrypted")
    if "unencrypted" in verdicts:
        return "unencrypted", "the host has swap that is not encrypted"
    if "unknown" in verdicts:
        return "unknown", "the host has a swap file, whose encryption cannot be seen"
    return "encrypted", "the host's swap is encrypted"


_SWAP_REQUIREMENT = (
    "the key service runs without mlock: switch the host's swap off or encrypt it "
    "(docs/connect-keys.md)"
)


_LISTENER_OPEN = re.compile(
    r"^\s*disable_unauthed_generate_root_endpoints\s*=\s*false\b", re.MULTILINE
)
_CLOSE_STEP = (
    "set disable_unauthed_generate_root_endpoints back to true (or remove it) in "
    "src/infra/connect/keyservice/config/openbao.hcl, 'docker restart' the container "
    f"{SERVICE}, unseal, and run 'papaia-ctl doctor key_service'"
)


def unauthed_root_open(repo_root: Path, ctx: Context | None = None) -> str | None:
    """Why the unauthenticated root token generation is open, or None: the listener setting
    in the configuration the service loads at its start, and, when the store is open, the
    service's own answer (the status of an attempt is readable only where the endpoint is
    on). While it is open the shares alone make a root token: the emergency path of
    docs/connect-keys.md, which must not stay."""
    folder = Path(repo_root) / "src" / "infra" / "connect" / "keyservice" / "config"
    try:
        for path in sorted(folder.glob("*.hcl")):
            if _LISTENER_OPEN.search(path.read_text(encoding="utf-8")):
                return f"the configuration {path.name} opens it"
    except OSError:
        pass
    if ctx is not None and ctx.bao is not None:
        done = ctx.bao.call(["read", "-format=json", "sys/generate-root/attempt"])
        if done.returncode == 0:
            return "the running service answers on it"
    return None


def _token_facts(ctx: Context) -> dict[str, int | None]:
    """label -> seconds left according to the key service itself, None where it refuses the
    token (revoked, lapsed, or no file). A token that lapsed is gone from the store."""
    assert ctx.bao is not None
    facts: dict[str, int | None] = {}
    for label, token in (
        ("registry", _read_registry_token(ctx)), ("recovery", _read_recovery(ctx))
    ):
        info = _lookup(ctx.bao, token) if token else None
        ttl = (info or {}).get("ttl")
        facts[label] = int(ttl) if info is not None and isinstance(ttl, int | float) else None
    return facts


def evaluate(
    config_dir: Path, repo_root: Path, *, run: Runner = subprocess.run, auto_renew: bool = False,
    now: float | None = None,
) -> tuple[str, str]:
    """(status, text) for `doctor key_service` and the alert check `core/key-service`:
    status is one of pass, warn, fail and skip. `auto_renew` lets the alert check renew a
    token that is due; the doctor only reads.

    While the store is open the tokens are looked up at the key service, so a revoked token
    fails the check; while it is sealed the last expiry the core saw is named, as such."""
    config_dir = Path(config_dir)
    moment = _now() if now is None else now
    if not enabled(config_dir):
        return "skip", "the key service is not switched on"
    found = probe(config_dir, repo_root, run=run)
    state = read_state(config_dir)
    fails: list[str] = []
    warns: list[str] = []
    if not (config_dir / TRUST_DIR / "ca.pem").is_file():
        fails.append(
            "the registry's CA file for the key service is missing: 'papaia-ctl start' "
            "(or 'papaia-ctl pki renew') writes it"
        )
    warn_days = _setting(config_dir, TOKEN_WARN_DAYS_KEY, DEFAULT_TOKEN_WARN_DAYS, 1, 30)
    opened = unauthed_root_open(repo_root)
    if opened:
        fails.append(
            f"a root token can be generated without authentication, with the shares alone "
            f"({opened}); {_CLOSE_STEP}"
        )
    if found.state in (STATE_STOPPED, STATE_UNREACHABLE):
        return "fail", " ".join([describe(found), *fails])
    sealed_minutes = _setting(config_dir, SEALED_MINUTES_KEY, DEFAULT_SEALED_MINUTES, 1, 10080)
    if found.state in (STATE_SEALED, STATE_UNINITIALISED):
        since = _parse_stamp(state.get("sealed_since"))
        age = (moment - since) / 60 if since is not None else 0
        text = describe(found)
        if found.state == STATE_UNINITIALISED:
            return ("fail" if fails else "warn"), " ".join([text, *fails])
        last = []
        for label in ("registry", "recovery"):
            at = _parse_stamp((state.get(f"{label}_token") or {}).get("expires_at"))
            if at is not None:
                hours = max(0, int((at - moment) // 3600))
                last.append(f"the {label} token ended in {hours} hours when last seen")
                if at - moment < warn_days * 86400:
                    fails.append(f"the {label} token ends in {hours} hours (as last seen)")
        note = (" (" + "; ".join(last) + ")") if last else ""
        if age >= sealed_minutes:
            return "fail", " ".join([f"{text} Sealed for {int(age)} minutes.{note}", *fails])
        return ("fail" if fails else "warn"), " ".join([text + note, *fails])
    if not state.get("bootstrapped"):
        return "warn", (
            "the key service is unsealed but not bootstrapped: 'papaia-ctl connect-keys bootstrap'"
        )
    ctx = context(config_dir, repo_root, run=run)
    if not opened and (running := unauthed_root_open(repo_root, ctx)):
        fails.append(
            f"a root token can be generated without authentication, with the shares alone "
            f"({running}); {_CLOSE_STEP}"
        )
    if auto_renew:
        try:
            renew(ctx, out=_Null())
        except KeyServiceError:
            pass  # the look at the tokens below says how much time is left
    runs = auto_renew or renewal_runs(config_dir, moment)
    if not runs:
        warns.append(
            "nothing renews the tokens regularly: enable the timer ('papaia-ctl checks timer "
            "enable') or run 'papaia-ctl connect-keys renew' at least daily from your own "
            "scheduler"
        )
    for label, left in _token_facts(ctx).items():
        period = PERIOD_HOURS[label] * 3600
        if left is None:
            flag = "--rotate-recovery" if label == "recovery" else "--token-only"
            fails.append(
                f"the {label} token is refused by the key service (revoked or lapsed): "
                f"'papaia-ctl connect-keys bootstrap {flag}'"
            )
        elif left < warn_days * 86400:
            fails.append(f"the {label} token ends in {left // 3600} hours ('connect-keys renew')")
        elif left < period // 3 and not runs:
            fails.append(
                f"the {label} token has {left // 86400} days left and nothing renews it: "
                "enable the timer or run 'papaia-ctl connect-keys renew'"
            )
    swap, swap_text = swap_state()
    if swap in ("unencrypted", "unknown"):
        warns.append(f"{swap_text}; {_SWAP_REQUIREMENT}")
    if fails:
        return "fail", "; ".join([*fails, *warns])
    if warns:
        return "warn", "; ".join(warns)
    return "pass", "the key service is unsealed and its tokens are valid"


class _Null:
    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        return None

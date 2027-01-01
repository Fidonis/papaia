"""The forced command behind a node's SSH key: the only thing the controller can run there.

On a node of a distributed installation, the unprivileged user `papaia` belongs to the
Docker group, which is root-equivalent. Its `authorized_keys` line therefore pins the key to
one command,

    restrict,from="<controller>",command="bash <root>/checkout/tools/papaia-ctl node-shell
        --node-root=<root>" ssh-ed25519 AAAA...

and this module is that command. It narrows what the key is used for, keeps a record of
every use, and refuses malformed requests:

* The requested command arrives in `SSH_ORIGINAL_COMMAND` and is parsed here, without a
  shell: split on whitespace, every word restricted to a small character set, at most a
  handful of words. Quotes, `$`, `;`, `/` and `..` cannot get through.
* Only the verbs in `VERBS` exist. Their arguments are names, checked against what the
  node's bundle declares (its services, its hooks); a caller can never pass a path.
* Uploads (`bundle-put`, `checkout-put`, `image-load`) arrive on stdin with a size limit.
  Archives are checked member by member before anything is written: no absolute names, no
  `..`, no links, no devices. A bundle is installed only once it is complete, and only
  for this node.
* Output streams as it is produced and the exit code is passed through. Every call leaves
  one line in the node's audit log.

What it does not do is protect a node from whoever holds the controller's key. Installing
a release (`checkout-put`) or a bundle (`bundle-put`) is part of the job, and either one can
replace this shim or the Compose files it runs, so that key is as powerful as the controller
itself and has to be kept like the CA keys next to it. The allowlist guards against mistakes
and makes every action visible in the audit log; it is not a sandbox for a hostile
controller.

The controller runs its own node through the same code (`--controller-config`), so the
local and the SSH executor cannot drift apart.

Exit codes: 0 done, 2 refused (unknown verb, bad argument), 3 failed, anything else is the
exit code of the command that ran.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from . import (
    addon_carry,
    addon_core_env,
    addon_link,
    backup,
    common,
    deployment,
    envtree,
    idp_bridge,
    link,
    migrations,
    node_audit_outbox,
    topology,
)

# One word of a command. No path separators, no shell metacharacters, no leading dash
# except for the few `--name=value` options a verb declares.
_WORD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=,+-]{0,127}$")
_OPTION_RE = re.compile(r"^--[a-z][a-z-]{0,30}=[A-Za-z0-9._:,+-]{1,64}$")
_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9.+-]{0,63}$")
MAX_WORDS = 24
MAX_COMMAND_LENGTH = 2048

MiB = 1024 * 1024
BUNDLE_LIMIT = 64 * MiB
CHECKOUT_LIMIT = 512 * MiB
IMAGE_LIMIT = 16 * 1024 * MiB
# A compressed archive may expand; the members together may not exceed this multiple.
EXPANSION_FACTOR = 8
LOG_TAIL_MAX = 10000
MODEL_REQUEST_LIMIT = 1 * MiB
KEEP_RELEASES = 2

BUNDLE_FILES = ".bundle-files"
NODE_NAME_FILE = "node-name"
RUNTIME_OVERRIDE = "docker-compose.link-gateway-user.override.yml"

# The image the volume archives are written and read with, the one `backup` uses on a
# single host.
BACKUP_IMAGE = (
    "alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
)
# A restore streams a volume through; it is bounded, not held in memory.
RESTORE_LIMIT = 1024 * 1024 * MiB
# `backup-stream` of a volume that does not exist: nothing to archive, not a failure.
EXIT_MISSING = 4
# `startgate-state put` while a container uses the volume: nothing was written.
EXIT_BUSY = 5
# The state of the core start gate in the volume of papaia-lifecycle, and how the archive of
# lib/startgate_seed.py replaces it (as _STARTGATE_REWIND_WRITE in lib/sh/backup.sh).
STARTGATE_VOLUME = "papaia-lifecycle-key"
STARTGATE_LIMIT = 64 * MiB
# A request of `startgate`: an action, account ids and one line of reason.
STARTGATE_REQUEST_LIMIT = 8192
STARTGATE_READ = (
    "if [ -f /volume/startgate-state.json ]; then cat /volume/startgate-state.json; fi"
)
STARTGATE_WRITE = (
    "rm -f /volume/startgate-seed && tar xf - -C /volume &&\n"
    "mv -f /volume/startgate-state.json.rewind /volume/startgate-state.json"
)

# Hook name -> the catalogue service that has to run on the node for it.
HOOKS = {
    "npm-provision": "nginx",
    "keycloak-role-sync": "keycloak",
}


class Refused(Exception):
    """A request the shim does not accept. Exit 2."""


class Failed(Exception):
    """A request that was accepted and did not work. Exit 3."""


# ─────────────────────────────────────────────────────────────────────────
# parsing
# ─────────────────────────────────────────────────────────────────────────


def parse_command(raw: str | None) -> list[str]:
    """Split the requested command into words, refusing anything unexpected."""
    if raw is None or not raw.strip():
        raise Refused("this key only runs papaia node commands; no command was given")
    if len(raw) > MAX_COMMAND_LENGTH:
        raise Refused("command too long")
    if any(ch in raw for ch in "\0\n\r"):
        raise Refused("command contains control characters")
    words = raw.split()
    if len(words) > MAX_WORDS:
        raise Refused("too many arguments")
    for word in words:
        if not (_WORD_RE.match(word) or _OPTION_RE.match(word)):
            shown = word if len(word) <= 40 else word[:37] + "..."
            raise Refused(f"argument not allowed: {shown!r}")
    return words


# ─────────────────────────────────────────────────────────────────────────
# context
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class Context:
    node: str
    checkout: Path
    config_dir: Path  # $PAPAIA_CONFIG_DIR on this node
    bundle: Path  # where the bundle's files are (the config dir on a remote node)
    audit_log: Path
    staging: Path
    remote: bool
    stdin: BinaryIO = field(default_factory=lambda: sys.stdin.buffer)
    run: Callable[..., int] = field(default=None)  # type: ignore[assignment]
    _manifest: dict | None = None

    def __post_init__(self) -> None:
        if self.run is None:
            self.run = _run

    @property
    def manifest(self) -> dict:
        if self._manifest is None:
            path = self.bundle / topology.NODE_MANIFEST
            if not path.is_file():
                raise Failed(f"no bundle installed on node '{self.node}' yet")
            try:
                self._manifest = json.loads(path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise Failed(f"the installed bundle is damaged: {exc}") from exc
        return self._manifest

    @property
    def services(self) -> list[str]:
        return list(self.manifest.get("services") or [])

    @property
    def profiles(self) -> list[str]:
        return list(self.manifest.get("profiles") or [])

    @property
    def releases(self) -> Path:
        return self.checkout.parent / "releases"


def _run(argv: list[str], **kwargs) -> int:
    """Run a command with this process's stdout and stderr, so its output streams."""
    try:
        return subprocess.run(argv, check=False, **kwargs).returncode  # noqa: S603
    except FileNotFoundError as exc:
        raise Failed(f"{argv[0]} not found on this node") from exc


def context_from_args(argv: list[str] | None = None) -> Context:
    parser = argparse.ArgumentParser(prog="papaia-ctl node-shell")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--node-root")
    parser.add_argument("--controller-config")
    parser.add_argument("--node")
    args = parser.parse_args(argv)
    if args.node_root:
        root = Path(args.node_root)
        # Written once by the node's install script: which node this is. A bundle for any
        # other node is refused.
        identity = root / NODE_NAME_FILE
        name = identity.read_text(encoding="utf-8").strip() if identity.is_file() else ""
        if not name:
            raise Refused(f"{identity} is missing; the node was not installed by papaia-ctl")
        return Context(
            node=name,
            checkout=root / "checkout",
            config_dir=root / "config",
            bundle=root / "config",
            audit_log=root / "audit.log",
            staging=root / "staging",
            remote=True,
        )
    if args.controller_config and args.node:
        config = Path(args.controller_config)
        node_dir = config / topology.NODES_DIR / args.node
        return Context(
            node=args.node,
            checkout=Path(args.repo_root),
            config_dir=config,
            bundle=node_dir / topology.BUNDLE_DIR,
            audit_log=node_dir / "audit.log",
            staging=node_dir / "staging",
            remote=False,
        )
    raise Refused("node-shell needs --node-root, or --controller-config with --node")


# ─────────────────────────────────────────────────────────────────────────
# archives
# ─────────────────────────────────────────────────────────────────────────


def read_limited(stream: BinaryIO, limit: int) -> bytes:
    """All of stdin, or a refusal once it exceeds `limit` bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise Refused(f"upload larger than {limit // MiB} MiB")
        chunks.append(chunk)
    return b"".join(chunks)


def safe_members(tar: tarfile.TarFile, limit: int) -> list[tarfile.TarInfo]:
    """The archive's members, once every one of them is a plain file or directory with a
    relative name that stays inside the target."""
    members = tar.getmembers()
    total = 0
    for member in members:
        name = member.name
        path = PurePosixPath(name)
        if not name or name.startswith("/") or path.is_absolute() or "\\" in name:
            raise Refused(f"archive member with an absolute name: {name!r}")
        if any(part == ".." for part in path.parts):
            raise Refused(f"archive member outside the target: {name!r}")
        if not (member.isfile() or member.isdir()):
            raise Refused(f"archive member is not a plain file or directory: {name!r}")
        total += member.size
        if total > limit * EXPANSION_FACTOR:
            raise Refused("archive expands beyond its size limit")
    return members


def extract(data: bytes, target: Path, limit: int) -> list[str]:
    """Extract a tar archive (plain or compressed) into an empty `target`. Returns the
    relative paths of the files written."""
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise Refused(f"not a tar archive: {exc}") from exc
    files: list[str] = []
    with tar:
        members = safe_members(tar, limit)
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True)
        for member in members:
            rel = PurePosixPath(member.name)
            if rel.parts and rel.parts[0] == ".":
                rel = PurePosixPath(*rel.parts[1:]) if len(rel.parts) > 1 else PurePosixPath()
            if not rel.parts:
                continue
            dest = target.joinpath(*rel.parts)
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise Refused(f"archive member cannot be read: {member.name!r}")
            with open(dest, "wb") as out:
                shutil.copyfileobj(source, out)
            # The mode the controller wrote, without write access for anyone else: rendered
            # configuration is read by the containers it is mounted into, while `.env` files
            # and keys arrive as 0600.
            os.chmod(dest, member.mode & 0o755)
            files.append(rel.as_posix())
    return files


# ─────────────────────────────────────────────────────────────────────────
# verbs
# ─────────────────────────────────────────────────────────────────────────


def _version(ctx: Context) -> str:
    return envtree.resolve_platform_version(ctx.checkout)


def verb_ping(ctx: Context, args: list[str]) -> int:
    _no_args(args)
    print(f"pong {ctx.node} {_version(ctx)}", flush=True)
    return 0


def _probe(argv: list[str]) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def verb_version(ctx: Context, args: list[str]) -> int:
    _no_args(args)
    bundle_version = ctx.manifest.get("papaia_version") if _has_bundle(ctx) else None
    print(
        json.dumps(
            {
                "node": ctx.node,
                "papaia_version": _version(ctx),
                "bundle_version": bundle_version,
                "docker": _probe(["docker", "version", "--format", "{{.Server.Version}}"]),
                "compose": _probe(["docker", "compose", "version", "--short"]),
                "python": sys.version.split()[0],
                "time": time.time(),
            }
        ),
        flush=True,
    )
    return 0


def _has_bundle(ctx: Context) -> bool:
    return (ctx.bundle / topology.NODE_MANIFEST).is_file()


def verb_status(ctx: Context, args: list[str]) -> int:
    _no_args(args)
    from . import status

    # The bundle, not the config dir: on the controller the config dir is the whole
    # installation, and this answers for the node.
    report = status.collect(ctx.bundle, ctx.checkout, include_addons=True)
    print(status.to_json(report), flush=True)
    return 0


def probe_link(peer: str, address: str, port: int, link_dir: Path, *, timeout: float = 5.0) -> dict:
    """A TLS handshake with a peer's link port, as the node's gateway makes it: client
    certificate, the link CA, the peer's name. Touches no service behind it: the peer
    refuses the connection right after the handshake, since nothing is routed for it."""
    result: dict = {"peer": peer, "address": address, "port": port}
    try:
        context = ssl.create_default_context(cafile=str(link_dir / "ca.crt"))
        context.load_cert_chain(str(link_dir / "node.crt"), str(link_dir / "node.key"))
    except (OSError, ssl.SSLError) as exc:
        result.update(ok=False, stage="certificates", reason=str(exc))
        return result
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=peer) as tls:
                cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        result.update(ok=False, stage="tls", reason=exc.verify_message or str(exc))
        return result
    except ssl.SSLError as exc:
        result.update(ok=False, stage="tls", reason=str(exc))
        return result
    except OSError as exc:
        result.update(ok=False, stage="connect", reason=str(exc))
        return result
    not_after = cert.get("notAfter")
    result.update(ok=True, stage="tls", peer_not_after=not_after)
    return result


def _probe_links(ctx: Context) -> list[dict]:
    edges_file = ctx.bundle / link.LINK_DIR / "edges.json"
    if not edges_file.is_file():
        return []
    summary = json.loads(edges_file.read_text(encoding="utf-8"))
    peers: dict[str, str] = {}
    for out in summary.get("outgoing") or []:
        peers.setdefault(out["peer"], out["peer_address"])
    probes = [
        probe_link(peer, address, int(summary["link_port"]), ctx.bundle / link.LINK_DIR)
        for peer, address in sorted(peers.items())
    ]
    return probes + _probe_lanes(ctx, summary)


def _probe_lanes(ctx: Context, summary: dict) -> list[dict]:
    """One failed probe per add-on whose lanes should run on this node and do not. None while
    the add-on itself is stopped: its networks are not there then."""
    found = []
    for addon in addon_link.linked_addons(ctx.bundle):
        path = addon_link.compose_file(ctx.bundle, addon)
        if not all(_network_exists(n) for n in addon_link.external_networks(path)):
            continue
        project = addon_link.project_name(_project(ctx), addon)
        running = set(_listing([
            "docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "status=running",
            "--format", '{{.Label "com.docker.compose.service"}}',
        ]))  # fmt: skip
        down = sorted(set(addon_link.lane_services(path)) - running)
        if down:
            peers = sorted({out["peer"] for out in summary.get("outgoing") or []
                            if out.get("addon") == addon})  # fmt: skip
            found.append({
                "peer": ", ".join(peers) or "the other nodes", "ok": False,
                "stage": f"link of add-on {addon}",
                "reason": f"{', '.join(down)} not running; run 'papaia-ctl start'",
            })  # fmt: skip
    return found


# Checks of the controller, which its own doctor runs: the last two need papaia-ctl's runtime
# environment, which a node does not have (it has PyYAML only).
# addon_data: on a node an add-on has one directory for every version. addon_files: what the
# operator confirmed is recorded on the controller, whose files every bundle brings.
DOCTOR_SKIP = ("addon_compat", "addon_data", "addon_files", "ctl_runtime", "state_epoch")


def verb_doctor(ctx: Context, args: list[str]) -> int:
    _no_args(args)
    from . import doctor

    skip = list(DOCTOR_SKIP)
    if idp_bridge.external(common.parse_env_file(ctx.bundle / ".env")):
        # The controller asks the provider once, about the add-ons of every node.
        skip.append("realm")
    # The controller's services read the configuration directory, not its node's bundle.
    report = doctor.run_checks(
        ctx.bundle, ctx.checkout, skip=skip,
        files_dir=None if ctx.remote else ctx.config_dir,
    )
    links = _probe_links(ctx)
    own = link.cert_not_after(ctx.bundle / link.LINK_DIR / "node.crt")
    print(
        json.dumps(
            {
                "node": ctx.node,
                "papaia_version": _version(ctx),
                "time": time.time(),
                "doctor": report.to_dict(),
                "links": links,
                "link_cert_not_after": own.strftime("%Y-%m-%dT%H:%M:%SZ") if own else None,
            }
        ),
        flush=True,
    )
    return 0


def verb_links(ctx: Context, args: list[str]) -> int:
    """The link probes alone, for a caller that polls: `doctor` also measures Docker."""
    _no_args(args)
    print(json.dumps({"node": ctx.node, "links": _probe_links(ctx)}), flush=True)
    return 0


# --- compose -----------------------------------------------------------------


def materialize(ctx: Context) -> None:
    """Hand the bundle to Compose: the `.env` files into the checkout, the state
    directories created, and the services that read files of their own told which user they
    run as.

    A `.env` the bundle does not carry is removed from the checkout: it belongs to a
    service that no longer runs on this node, and its secrets have no business here."""
    for rel_dir in envtree.discover_env_examples(ctx.checkout):
        source = ctx.bundle / rel_dir / ".env" if rel_dir else ctx.bundle / ".env"
        target = ctx.checkout / "src" / rel_dir / ".env"
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        elif target.is_file():
            target.unlink()
    for rel in ctx.manifest.get("state_dirs") or []:
        common.ensure_dir(ctx.config_dir / rel)
    if link.GATEWAY_PROFILE in ctx.profiles:
        # The gateway reads the node's key file, which belongs to the user running this.
        user = f"{os.getuid()}:{os.getgid()}"
        override = {"services": {link.GATEWAY_SERVICE: {"user": user}}}
        if ctx.remote and topology.AGENTGATEWAY_SERVICE in ctx.services:
            # Likewise the files the bundle brought for these two: `UID` of the root .env
            # and the override of `render` name the controller's account.
            override["services"].update(
                {name: {"user": user} for name in _reads_bundle_files(ctx)})
        if ctx.remote and idp_bridge.PROFILE in ctx.profiles:
            # And the certificate of the bridge to an external Keycloak.
            override["services"][idp_bridge.SERVICE] = {"user": user}
        common.atomic_write(
            ctx.bundle / "overrides" / RUNTIME_OVERRIDE,
            common.with_generated_marker(json.dumps(override, indent=2) + "\n"),
        )


def _reads_bundle_files(ctx: Context) -> list[str]:
    """The services of agentgateway on this node that run as the owner of its files."""
    names = ["agentgateway-db-maintenance"]
    if topology.MEMORY_PROCESSOR_PROFILE in ctx.profiles:
        names.append(topology.MEMORY_PROCESSOR_PROFILE)
    return names


def _network_exists(name: str) -> bool:
    return (
        subprocess.run(
            ["docker", "network", "inspect", name],
            capture_output=True,
            timeout=15,
            check=False,
        ).returncode
        == 0
    )


def compose_files(ctx: Context) -> list[str]:
    files = ["-f", str(ctx.checkout / "src" / "docker-compose.yml")]
    if link.GATEWAY_PROFILE in ctx.profiles:
        files += ["-f", str(ctx.checkout / link.GATEWAY_FRAGMENT)]
    overrides = ctx.bundle / "overrides"
    if overrides.is_dir():
        from . import gen_override

        for path in sorted(overrides.glob("docker-compose.*.override.yml")):
            nets = gen_override.external_networks(path)
            # An add-on's network exists once the add-on runs; until then its override is
            # left out, as `start` does on a single host.
            if nets and not all(_network_exists(net) for net in nets):
                continue
            files += ["-f", str(path)]
    return files


def compose_argv(ctx: Context, *args: str) -> list[str]:
    return [
        "docker",
        "compose",
        *compose_files(ctx),
        "--env-file",
        str(ctx.checkout / "src" / ".env"),
        *args,
    ]


def node_addons(ctx: Context) -> dict[str, Path]:
    """The add-ons placed on this node: name -> its directory here."""
    found: dict[str, Path] = {}
    for entry in deployment.active_addons(deployment.load(ctx.bundle)):
        name = str(entry.get("name") or "")
        if name and entry.get("path"):
            found[name] = deployment.resolve_addon_path(entry, ctx.checkout)
    return found


def node_addon_projects(ctx: Context) -> dict[str, str]:
    """The add-ons placed on this node: name -> its Compose project (as on the
    controller, deployment.addon_project)."""
    found: dict[str, str] = {}
    for entry in deployment.active_addons(deployment.load(ctx.bundle)):
        name = str(entry.get("name") or "")
        if name and entry.get("path"):
            found[name] = deployment.addon_project(entry, ctx.checkout)
    return found


def _addon(ctx: Context, target: str) -> tuple[str, Path]:
    name = target.removeprefix("addon:")
    path = node_addons(ctx).get(name)
    if path is None:
        raise Refused(f"add-on '{name}' does not run on node '{ctx.node}'")
    if not (path / "docker-compose.yml").is_file():
        raise Failed(f"add-on '{name}' has no docker-compose.yml at {path}")
    return name, path


def addon_compose_argv(
    ctx: Context,
    name: str,
    path: Path,
    *args: str,
    core_env: Path | None = None,
    mirror_override: Path | None = None,
) -> list[str]:
    """`docker compose` for one add-on, as `papaia-ctl addon` runs it on a single host:
    its own project (deployment.addon_project), its override files and after them
    `mirror_override` (gen_override.addon_image_mirror_override), the root and its own
    .env, and last `core_env`, the keys the core owns (lib/addon_core_env.py)."""
    files = ["-f", str(path / "docker-compose.yml")]
    for override in addon_override_paths(ctx, name, starting=args[:1] == ("up",)):
        files += ["-f", str(override)]
    if mirror_override is not None:
        files += ["-f", str(mirror_override)]
    env_files = ["--env-file", str(ctx.checkout / "src" / ".env")]
    if (path / ".env").is_file():
        env_files += ["--env-file", str(path / ".env")]
    if core_env is not None:
        env_files += ["--env-file", str(core_env)]
    project = node_addon_projects(ctx).get(name) or path.name
    return ["docker", "compose", "-p", project, *files, *env_files, *args]


def addon_override_paths(ctx: Context, name: str, *, starting: bool = False) -> list[Path]:
    """The add-on's override files in the node's bundle, in the order Compose reads them. For
    a start without those that dock onto a network of a module that does not run, as on a
    single host: two modules that dock onto each other could never start otherwise."""
    if starting:
        from . import gen_override

        return gen_override.usable_addon_override_files(ctx.bundle, name)
    overrides = ctx.bundle / "overrides" / "addons"
    if not overrides.is_dir():
        return []
    return sorted(overrides.glob(f"docker-compose.{name}-*.override.yml"))


def _carried(ctx: Context, name: str) -> dict | None:
    """What this node has to prepare for an add-on whose files came from the controller's
    configuration directory (lib/addon_carry.py), or None."""
    found = ctx.manifest.get(addon_carry.MANIFEST_KEY) or {}
    return found.get(name) if ctx.remote else None


def _owned_by(folder: Path, uid: int) -> bool:
    private = [p for p in folder.iterdir() if p.is_file() and p.stat().st_mode & 0o077 == 0]
    return all(p.stat().st_uid == uid for p in private)


def _as_root(ctx: Context, folder: Path, *command: str) -> int:
    """Run a command that changes owners below `folder`, which the container sees as /files."""
    return ctx.run([
        "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
        "--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH",
        "--security-opt", "no-new-privileges:true",
        "-v", f"{folder}:/files", BACKUP_IMAGE, *command,
    ])  # fmt: skip


def _take_folders(ctx: Context, files: list[str]) -> None:
    """The folders of the bundle's files that Docker made for root become the account's.
    Docker makes the source of a mount that is missing here on purpose, with every folder above
    it: the model gateway's audit certificate, which never leaves the controller, has the
    folder of the add-ons' certificates above it."""
    foreign = sorted({
        parent.as_posix()
        for rel in files
        for parent in list(PurePosixPath(rel).parents)[:-1]
        if (ctx.config_dir / parent).is_dir()
        and not os.access(ctx.config_dir / parent, os.W_OK | os.X_OK)
    })
    if foreign and _as_root(
        ctx, ctx.config_dir, "chown", "-h", f"{os.getuid()}:{os.getgid()}",
        *(f"/files/{rel}" for rel in foreign),
    ) != 0:  # fmt: skip
        raise Failed(f"{', '.join(foreign)}: belongs to another account, and could not be taken")


def _hand_over(ctx: Context) -> None:
    """The private files the bundle brought for a service with a user of its own go to that
    user. The account of the node may not change an owner itself, so a container does; the
    folders stay the account's, which replaces the files with the next bundle."""
    for carried in (ctx.manifest.get(addon_carry.MANIFEST_KEY) or {}).values():
        for rel, uid in (carried.get("owners") or {}).items():
            folder = ctx.config_dir / rel
            if not folder.is_dir():
                continue
            os.chmod(folder, 0o711)
            if _owned_by(folder, int(uid)):
                continue
            code = _as_root(
                ctx, folder, "find", "/files", "-maxdepth", "1", "-type", "f", "-perm", "600",
                "-exec", "chown", str(int(uid)), "{}", "+",
            )  # fmt: skip
            if code != 0:
                raise Failed(f"{folder}: the files could not be handed to user {uid}")


def _prepare_addon(ctx: Context, name: str) -> None:
    """Before the containers of such an add-on start: its folders, so Docker does not create
    them for root, the owners of its keys, and its erasure journal."""
    carried = _carried(ctx, name)
    if carried is None:
        return
    for rel in carried.get("folders") or []:
        path = ctx.config_dir / rel
        common.ensure_dir(path)
        # The keys an add-on makes are taken only from folders nobody else may write to
        # (lib/client_keys.py), and the account's umask may allow its group.
        for folder in (path, *path.parents):
            if folder == ctx.config_dir:
                break
            if folder.stat().st_uid == os.getuid():
                os.chmod(folder, folder.stat().st_mode & 0o755)
    for rel in carried.get("root_folders") or []:
        path = ctx.config_dir / rel
        common.ensure_dir(path.parent)
        if path.is_dir() and path.stat().st_uid == os.getuid() and not any(path.iterdir()):
            path.rmdir()
    _hand_over(ctx)
    if carried.get("journal"):
        from . import erasure_journal

        _ensure_journal_folder(ctx)
        backup_dir = common.parse_env_file(ctx.bundle / ".env").get("PAPAIA_BACKUP_DIR", "")
        try:
            erasure_journal.ensure_journal_file(
                Path(backup_dir) / erasure_journal.JOURNAL_FOLDER, name, os.getuid())
        except (erasure_journal.ErasureJournalError, OSError) as exc:
            raise Failed(str(exc)) from exc


def _addon_compose(ctx: Context, target: str, *args: str) -> int:
    name, path = _addon(ctx, target)
    materialize(ctx)
    if args[:1] == ("up",):
        _prepare_addon(ctx, name)
    root = common.parse_env_file(ctx.checkout / "src" / ".env")
    source = ctx.bundle / "addons" / name / ".env"
    if source.is_file():
        common.copy_env_file(source, path / ".env")
        if any(addon_core_env.owned(key) for key in common.parse_env_file(source)):
            text = source.read_text(encoding="utf-8")
            common.write_env_text(path / ".env", addon_core_env.with_core_values(text, root))
    with tempfile.TemporaryDirectory(prefix="papaia-core-env-") as tmp:
        core_env = Path(tmp) / "core.env"
        keys = addon_core_env.env_text(root)
        if _carried(ctx, name) is not None:
            # `${UID}` of the root .env is the controller's account; the files are this one's.
            keys += f"UID={os.getuid()}\nGID={os.getgid()}\n"
        common.atomic_write_private(core_env, keys)
        # With PAPAIA_IMAGE_MIRROR the add-on's images come through the mirror, as on a
        # single host (lib/sh/addon.sh).
        import yaml

        from . import gen_override, images

        mirror_file = Path(tmp) / "image-mirror.override.yml"
        try:
            mirror = images.validate_mirror(root.get(images.MIRROR_VAR, "").strip())
            mirrored = gen_override.write_addon_image_mirror_override(
                path / "docker-compose.yml",
                addon_override_paths(ctx, name, starting=args[:1] == ("up",)), mirror,
                mirror_file,
            )
        except (images.ImageError, OSError, yaml.YAMLError) as exc:
            raise Failed(f"add-on '{name}': the image mirror override: {exc}") from exc
        argv = addon_compose_argv(
            ctx, name, path, *args, core_env=core_env,
            mirror_override=mirror_file if mirrored else None,
        )
        # When the add-on's files do not load, `stop`/`down`/`ps` fall back to
        # COMPOSE_PROJECT_NAME, which Compose copies from the root .env over `-p`, and
        # would act on the core stack (lib/sh/addon.sh, _addon_compose_with_env).
        return ctx.run(argv, env={**os.environ, "COMPOSE_PROJECT_NAME": argv[3]})


def _link_target(names: list[str]) -> str | None:
    """A `link:<add-on>` target, which stands alone: the lanes of an add-on on this node are
    a project of their own (lib/addon_link.py)."""
    links = [n for n in names if n.startswith("link:")]
    if not links:
        return None
    if len(names) != 1:
        raise Refused("the link of an add-on is started and stopped on its own")
    return links[0].removeprefix("link:")


def _clear_earlier_network(ctx: Context, network: str, project: str) -> None:
    """The add-on ran on this node before and left its network behind, which a stand-in of the
    same name cannot take over. It goes: only core services may still be on it, and they are
    joined again when the core starts. Failed while anything else uses it."""
    if not _network_exists(network):
        return
    found = _listing(["docker", "network", "inspect", "--format",
                      '{{index .Labels "com.docker.compose.project"}}', network])
    if found == [project]:
        return
    members = _listing([
        "docker", "ps", "--all", "--filter", f"network={network}",
        "--format", '{{.Names}}\t{{.Label "com.docker.compose.project"}}',
    ])  # fmt: skip
    others = [line.partition("\t")[0] for line in members
              if line.partition("\t")[2] != _project(ctx)]
    if others:
        raise Failed(f"the network {network} of an earlier placement is still used by"
                     f" {', '.join(sorted(others))}; remove these containers first")
    for line in members:
        ctx.run(["docker", "network", "disconnect", "--force", network, line.partition("\t")[0]])
    print(f"removing the network {network}, left from when the add-on ran on this node",
          flush=True)
    if ctx.run(["docker", "network", "rm", network]) != 0:
        raise Failed(f"the network {network} of an earlier placement could not be removed")


def _link_compose(ctx: Context, addon: str, *args: str) -> int:
    """`docker compose` for the lanes of an add-on. On the add-on's node they join networks
    its own project creates: while one is missing the add-on does not run, and there is
    nothing to join. `stop` and `down` go by the project's name, so they also reach what a
    bundle no longer names."""
    project = addon_link.project_name(_project(ctx), addon)
    if args[0] != "up":
        # In an empty directory, where Compose finds no file of another project.
        ctx.staging.mkdir(parents=True, exist_ok=True)
        return ctx.run(["docker", "compose", "-p", project, *args], cwd=str(ctx.staging))
    path = addon_link.compose_file(ctx.bundle, addon)
    if not path.is_file():
        raise Refused(f"add-on '{addon}' has no link on node '{ctx.node}'")
    missing = [n for n in addon_link.external_networks(path) if not _network_exists(n)]
    if missing:
        print(f"add-on {addon} does not run (no network {', '.join(missing)}); its link starts"
              " with it", flush=True)
        return 0
    for network in addon_link.own_networks(path):
        _clear_earlier_network(ctx, network, project)
    user = f"{os.getuid()}:{os.getgid()}"
    return ctx.run(
        ["docker", "compose", "-p", project, "-f", str(path), *args, "--remove-orphans"],
        env={**os.environ, addon_link.USER_VARIABLE: user},
    )


def compose_targets(ctx: Context, names: list[str]) -> list[str]:
    """Compose services for the requested targets: catalogue services placed on this
    node, or the gateway. Anything else is refused."""
    services: list[str] = []
    for name in names:
        if name == link.GATEWAY_SERVICE and link.GATEWAY_PROFILE in ctx.profiles:
            candidates = [link.GATEWAY_SERVICE]
        elif name in ctx.services:
            # Naming a service switches its profile on, which would start the memory
            # processor of an installation without the memory.
            candidates = [
                s.name
                for s in topology.services_of(ctx.checkout, [name])
                if s.profiles != (topology.MEMORY_PROCESSOR_PROFILE,)
                or topology.MEMORY_PROCESSOR_PROFILE in ctx.profiles
            ]
        else:
            raise Refused(f"'{name}' does not run on node '{ctx.node}'")
        services += [c for c in candidates if c not in services]
    return services


def _split_options(args: list[str], allowed: set[str]) -> tuple[list[str], dict[str, str]]:
    names: list[str] = []
    options: dict[str, str] = {}
    for arg in args:
        if arg.startswith("--"):
            key, _, value = arg[2:].partition("=")
            if key not in allowed:
                raise Refused(f"option not allowed: --{key}")
            options[key] = value
        else:
            names.append(arg)
    return names, options


def _compose(ctx: Context, *args: str) -> int:
    materialize(ctx)
    return ctx.run(compose_argv(ctx, *args))


def _addon_target(names: list[str]) -> str | None:
    """An `addon:<name>` target, which stands alone: an add-on is its own project."""
    addons = [n for n in names if n.startswith("addon:")]
    if not addons:
        return None
    if len(names) != 1:
        raise Refused("an add-on is started and stopped on its own")
    return addons[0]


def verb_compose_up(ctx: Context, args: list[str]) -> int:
    names, _ = _split_options(args, set())
    addon = _addon_target(names)
    if addon:
        return _addon_compose(ctx, addon, "up", "-d")
    linked = _link_target(names)
    if linked:
        return _link_compose(ctx, linked, "up", "-d")
    targets = compose_targets(ctx, names)
    if ctx.remote and "lifecycle" in (names or ctx.services):
        _ensure_journal_folder(ctx)
    return _compose(ctx, "up", "-d", *targets)


def _ensure_journal_folder(ctx: Context) -> None:
    """papaia-lifecycle mounts the erasure journal folder of its node and Compose does not
    create it. On the controller `render` does; on another node it is made here, once, under
    the rule of `render`: a folder that went missing afterwards stops the start."""
    from . import render_core

    target = common.parse_env_file(ctx.bundle / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not target:
        return  # Compose names the missing mount
    try:
        if not (ctx.config_dir / render_core.JOURNAL_TARGET_FILE).is_file():
            Path(target).mkdir(mode=0o700, parents=True, exist_ok=True)
        render_core._ensure_journal_folder(ctx.config_dir, Path(target))
    except (render_core.RenderError, OSError) as exc:
        raise Failed(str(exc)) from exc


def verb_compose_down(ctx: Context, args: list[str]) -> int:
    names, _ = _split_options(args, set())
    addon = _addon_target(names)
    if addon:
        return _addon_compose(ctx, addon, "down")
    linked = _link_target(names)
    if linked:
        return _link_compose(ctx, linked, "down")
    if names:
        # Only the named services: stop and remove their containers, keep the rest.
        return _compose(ctx, "rm", "--stop", "--force", *compose_targets(ctx, names))
    return _compose(ctx, "down")


def _listing(argv: list[str], env: dict[str, str] | None = None) -> list[str]:
    """The lines a listing command prints, through _run: its output goes to a temporary
    file, its errors stream to this process's stderr. Failed when it fails."""
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as out:
        code = _run(argv, env=env, stdout=out)
        if code != 0:
            raise Failed(f"{' '.join(argv[:2])} {argv[-1]} failed (exit {code}), see above")
        out.seek(0)
        text = out.read()
    return [line.strip() for line in text.splitlines() if line.strip()]


def verb_compose_prune(ctx: Context, args: list[str]) -> int:
    """Remove the containers of the core services that no longer run on this node: their
    profiles are all off, or the service now runs on another node. `up` leaves such a
    container alone, since its service is still declared, so it would keep running. Its
    volumes stay. Every profile the files declare is set for the listing and the removal,
    so Compose finds a service whatever its profile, as `start` does on one host."""
    _no_args(args)
    return _prune(ctx, None)


def verb_gateway_prune(ctx: Context, args: list[str]) -> int:
    """Remove the model gateway that is switched off, or placed elsewhere. It answers under
    the name the other one takes (`litellm`), so `start` runs this before the core services
    and stops when it fails."""
    _no_args(args)
    return _prune(ctx, (topology.LITELLM_SERVICE, topology.AGENTGATEWAY_SERVICE))


def _prune(ctx: Context, only: tuple[str, ...] | None) -> int:
    materialize(ctx)
    declared = ",".join(_listing(compose_argv(ctx, "config", "--profiles")))
    if not declared:
        return 0
    active = set(_listing(compose_argv(ctx, "config", "--services")))
    env = {**os.environ, "COMPOSE_PROFILES": declared}
    running = _listing(compose_argv(ctx, "ps", "--all", "--format", "{{.Service}}"), env)
    gone = [s for i, s in enumerate(running) if s not in active and s not in running[:i]
            and (only is None or s in only)]
    if not gone:
        return 0
    print(
        f"removing the containers that no longer run on node '{ctx.node}' (a profile that"
        f" is off, or a service placed elsewhere): {' '.join(gone)}; their volumes are kept",
        flush=True,
    )
    return ctx.run(compose_argv(ctx, "rm", "--stop", "--force", *gone), env=env)


def verb_compose_stop(ctx: Context, args: list[str]) -> int:
    names, _ = _split_options(args, set())
    addon = _addon_target(names)
    if addon:
        return _addon_compose(ctx, addon, "stop")
    linked = _link_target(names)
    if linked:
        return _link_compose(ctx, linked, "stop")
    return _compose(ctx, "stop", *compose_targets(ctx, names))


def verb_compose_restart(ctx: Context, args: list[str]) -> int:
    names, _ = _split_options(args, set())
    return _compose(ctx, "restart", *compose_targets(ctx, names))


def verb_compose_pull(ctx: Context, args: list[str]) -> int:
    names, _ = _split_options(args, set())
    return _compose(ctx, "pull", *compose_targets(ctx, names))


def verb_gateway_reload(ctx: Context, args: list[str]) -> int:
    """Make a running link gateway load its files and its Compose settings. `restart` would
    do neither for a changed override, and it would start a gateway someone stopped."""
    _no_args(args)
    materialize(ctx)
    listing = subprocess.run(
        compose_argv(ctx, "ps", "--quiet", "--status", "running", link.GATEWAY_SERVICE),
        capture_output=True,
        text=True,
        check=False,
    )
    if listing.returncode != 0:
        raise Failed((listing.stderr or "compose ps failed").strip())
    if not listing.stdout.strip():
        print("the link gateway is not running; it loads its files when it starts", flush=True)
        return 0
    code = ctx.run(compose_argv(ctx, "up", "-d", "--force-recreate", link.GATEWAY_SERVICE))
    # The lanes read the same certificates; one that was stopped stays stopped.
    for addon in addon_link.linked_addons(ctx.bundle):
        project = addon_link.project_name(_project(ctx), addon)
        running = _listing(["docker", "ps", "--quiet", "--filter",
                            f"label=com.docker.compose.project={project}"])
        if code == 0 and running:
            code = _link_compose(ctx, addon, "up", "-d")
    return code


def verb_compose_ps(ctx: Context, args: list[str]) -> int:
    _no_args(args)
    return _compose(ctx, "ps", "--all")


def verb_compose_logs(ctx: Context, args: list[str]) -> int:
    names, options = _split_options(args, {"tail"})
    tail = options.get("tail", "200")
    if not tail.isdigit() or not 0 < int(tail) <= LOG_TAIL_MAX:
        raise Refused(f"--tail must be a number between 1 and {LOG_TAIL_MAX}")
    return _compose(ctx, "logs", "--no-color", "--tail", tail, *compose_targets(ctx, names))


# --- uploads -------------------------------------------------------------


def _remote_only(ctx: Context, verb: str) -> None:
    if not ctx.remote:
        raise Refused(f"{verb} is for remote nodes; the controller reads its own tree")


def verb_bundle_put(ctx: Context, args: list[str]) -> int:
    """Install a bundle from stdin. The archive is checked and unpacked completely before
    the first file of the installed bundle is replaced, and it must be this node's."""
    _no_args(args)
    _remote_only(ctx, "bundle-put")
    data = read_limited(ctx.stdin, BUNDLE_LIMIT)
    incoming = ctx.staging / "bundle"
    files = extract(data, incoming, BUNDLE_LIMIT)
    manifest_path = incoming / topology.NODE_MANIFEST
    if not manifest_path.is_file():
        raise Refused("the archive is not a node bundle (no node.json)")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise Refused(f"the bundle's node.json is damaged: {exc}") from exc
    if manifest.get("node") != ctx.node:
        raise Refused(f"this bundle is for node '{manifest.get('node')}', not for '{ctx.node}'")
    previous_list = ctx.config_dir / BUNDLE_FILES
    previous = (
        set(previous_list.read_text(encoding="utf-8").split("\n")) - {""}
        if previous_list.is_file()
        else set()
    )
    common.ensure_dir(ctx.config_dir)
    _take_folders(ctx, files)
    _swap_bundle(ctx, incoming, files, previous)
    common.atomic_write(previous_list, "\n".join(sorted(files)) + "\n")
    shutil.rmtree(incoming, ignore_errors=True)
    ctx._manifest = manifest
    for rel in manifest.get("state_dirs") or []:
        common.ensure_dir(ctx.config_dir / rel)
    # At once: a running service reads its key again when Docker restarts it.
    _hand_over(ctx)
    print(f"bundle installed on {ctx.node}: {len(files)} files", flush=True)
    return 0


# Written on the node by the services that run there: a bundle only brings the empty files.
_NODE_WRITTEN = "audit/outbox/"


def _swap_bundle(ctx: Context, incoming: Path, files: list[str], previous: set[str]) -> None:
    """Move the unpacked bundle into the config dir. Every file it replaces or retires is
    set aside first, so a failure halfway puts the previous bundle back."""
    saved = ctx.staging / "bundle-previous"
    shutil.rmtree(saved, ignore_errors=True)
    stale = [
        rel
        for rel in sorted(previous - set(files))
        if not rel.startswith(("..", _NODE_WRITTEN))
    ]
    moved: list[tuple[Path, Path | None]] = []  # (installed path, its saved original)
    try:
        for rel in files:
            dest = ctx.config_dir / rel
            if rel.startswith(_NODE_WRITTEN) and dest.is_file():
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            original = None
            if dest.exists() or dest.is_symlink():
                original = saved / rel
                original.parent.mkdir(parents=True, exist_ok=True)
                os.replace(dest, original)
            moved.append((dest, original))
            os.replace(incoming / rel, dest)
        for rel in stale:
            path = ctx.config_dir / rel
            if path.is_file():
                original = saved / rel
                original.parent.mkdir(parents=True, exist_ok=True)
                os.replace(path, original)
                moved.append((path, original))
    except OSError as exc:
        for dest, original in reversed(moved):
            try:
                if dest.is_dir() and not dest.is_symlink():
                    shutil.rmtree(dest)
                elif dest.exists() or dest.is_symlink():
                    dest.unlink()
                if original is not None:
                    os.replace(original, dest)
            except OSError:
                pass
        raise Failed(f"could not install the bundle, the previous one is kept: {exc}") from exc
    shutil.rmtree(saved, ignore_errors=True)


def verb_checkout_put(ctx: Context, args: list[str]) -> int:
    """Install a release of the checkout from stdin and point `checkout` at it."""
    _remote_only(ctx, "checkout-put")
    if len(args) != 1 or not _VERSION_RE.match(args[0]):
        raise Refused("checkout-put needs the release version as its only argument")
    version = args[0]
    data = read_limited(ctx.stdin, CHECKOUT_LIMIT)
    releases = ctx.releases
    common.ensure_dir(releases)
    incoming = releases / f".incoming-{version}"
    extract(data, incoming, CHECKOUT_LIMIT)
    if (
        not (incoming / "tools" / "papaia-ctl").is_file()
        or not (incoming / "src" / "docker-compose.yml").is_file()
    ):
        shutil.rmtree(incoming, ignore_errors=True)
        raise Refused("the archive is not a papAIa checkout")
    target = releases / version
    if target.exists():
        retired = releases / f".retired-{version}-{int(time.time())}"
        os.replace(target, retired)
        shutil.rmtree(retired, ignore_errors=True)
    os.replace(incoming, target)
    link_tmp = ctx.checkout.with_name(ctx.checkout.name + ".new")
    if link_tmp.is_symlink() or link_tmp.exists():
        link_tmp.unlink()
    os.symlink(Path("releases") / version, link_tmp)
    os.replace(link_tmp, ctx.checkout)
    _prune_releases(releases, keep=version)
    print(f"checkout on {ctx.node} is now {version}", flush=True)
    return 0


def _release_order(path: Path) -> tuple:
    """Newer releases sort higher: by version number, a pre-release below its release.
    A name that is no version sorts below every version, by modification time."""
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)(.*)$", path.name)
    if match is None:
        return (0, path.stat().st_mtime)
    major, minor, patch, suffix = match.groups()
    return (1, int(major), int(minor), int(patch), suffix == "", suffix)


def _prune_releases(releases: Path, keep: str) -> None:
    others = sorted(
        (
            p
            for p in releases.iterdir()
            if p.is_dir() and not p.name.startswith(".") and p.name != keep
        ),
        key=_release_order,
        reverse=True,
    )
    for old in others[KEEP_RELEASES - 1 :]:
        shutil.rmtree(old, ignore_errors=True)


def verb_image_load(ctx: Context, args: list[str]) -> int:
    """`docker load` from stdin, for a node without registry access."""
    _no_args(args)
    try:
        proc = subprocess.Popen(["docker", "load"], stdin=subprocess.PIPE)  # noqa: S603
    except FileNotFoundError as exc:
        raise Failed("docker not found on this node") from exc
    assert proc.stdin is not None
    total = 0
    try:
        while True:
            chunk = ctx.stdin.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > IMAGE_LIMIT:
                proc.kill()
                raise Refused(f"image upload larger than {IMAGE_LIMIT // MiB} MiB")
            proc.stdin.write(chunk)
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    return proc.wait()


def verb_hook(ctx: Context, args: list[str]) -> int:
    """A provisioning step that has to run where its service runs."""
    if len(args) != 1 or args[0] not in HOOKS:
        raise Refused(f"hook needs one of: {', '.join(sorted(HOOKS))}")
    hook = args[0]
    if HOOKS[hook] not in ctx.services:
        raise Refused(f"hook {hook} needs '{HOOKS[hook]}', which does not run on '{ctx.node}'")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ctx.checkout / "tools")
    return ctx.run(
        [
            sys.executable,
            "-m",
            "lib.cli",
            "--repo-root",
            str(ctx.checkout),
            "--config-dir",
            str(ctx.config_dir),
            hook,
        ],
        env=env,
    )


# --- keys of add-ons ----------------------------------------------------


def verb_client_keys(ctx: Context, args: list[str]) -> int:
    """The public keys the add-ons of this node wrote (`client_keys[]` of their manifests)
    as JSON, client -> JWK set or null, for the controller to register them in the realm of
    an external Keycloak (docs/external-realm.md). Public keys only: client_keys refuses a
    file with a private member. Nothing changes here."""
    _no_args(args)
    from . import client_keys

    found: dict[str, dict | None] = {}
    try:
        for name, path in node_addons(ctx).items():
            label = f"add-on {name}"
            manifest, reason = deployment.load_addon_manifest(path)
            if manifest is None:
                raise Failed(f"{label}: {reason}")
            for entry in client_keys.parse_declarations(manifest.get("client_keys") or [], label):
                keys = client_keys.read_jwks(
                    ctx.config_dir / "addons" / name, entry.jwks_file, label)  # fmt: skip
                found[entry.client] = {"keys": keys} if keys else None
    except client_keys.ClientKeyError as exc:
        raise Failed(str(exc)) from None
    print(json.dumps(found), flush=True)
    return 0


# --- audit outbox -------------------------------------------------------


def verb_audit_outbox_read(ctx: Context, args: list[str]) -> int:
    """The first rows of this node's audit outbox as JSON, for the controller to deliver
    (docs/audit.md, "Rows of other nodes"). Nothing changes here."""
    _no_args(args)
    _remote_only(ctx, "audit-outbox-read")
    try:
        answer = node_audit_outbox.read_rows(ctx.config_dir)
    except (node_audit_outbox.OutboxError, OSError) as exc:
        raise Failed(str(exc)) from None
    print(json.dumps(answer), flush=True)
    return 0


def verb_audit_outbox_drop(ctx: Context, args: list[str]) -> int:
    """Remove the first rows of this node's audit outbox once papaia-audit acknowledged
    them: `audit-outbox-drop <count> <sha256 of those lines>`."""
    _remote_only(ctx, "audit-outbox-drop")
    if len(args) != 2 or not args[0].isdigit():
        raise Refused("audit-outbox-drop needs the number of rows and their SHA-256")
    try:
        left = node_audit_outbox.drop_rows(ctx.config_dir, int(args[0]), args[1])
    except node_audit_outbox.RequestError as exc:
        raise Refused(str(exc)) from None
    except (node_audit_outbox.OutboxError, OSError) as exc:
        raise Failed(str(exc)) from None
    print(json.dumps({"dropped": int(args[0]), "left": left}), flush=True)
    return 0


# --- model gateway ------------------------------------------------------


def verb_model_admin(ctx: Context, args: list[str]) -> int:
    """One key management call of LiteLLM for the controller (docs/model-gateway.md):
    the request as JSON on stdin, `{"status": .., "body": ..}` on stdout. Only on LiteLLM's
    node and only the calls lib/model_gateway.py allows; the master key stays in the
    container."""
    _no_args(args)
    if "litellm" not in ctx.services:
        raise Refused(f"LiteLLM does not run on node '{ctx.node}'")
    from . import model_gateway

    raw = ctx.stdin.read(MODEL_REQUEST_LIMIT + 1)
    if len(raw) > MODEL_REQUEST_LIMIT:
        raise Refused("request too large")
    try:
        request = json.loads(raw)
        method, path, body = str(request["method"]), str(request["path"]), request["body"]
    except (ValueError, KeyError, TypeError):
        raise Refused("not a management request") from None
    try:
        model_gateway.check_call(method, path)
        status, payload = model_gateway.local_admin(ctx.bundle).call(method, path, body)
    except model_gateway.Unavailable as exc:
        raise Failed(str(exc)) from None
    except model_gateway.ModelGatewayError as exc:
        raise Refused(str(exc)) from None
    print(json.dumps({"status": status, "body": json.dumps(payload)}), flush=True)
    return 0


# --- backup and restore -------------------------------------------------


def _project(ctx: Context) -> str:
    return common.parse_env_file(ctx.bundle / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"


def _retained_names(ctx: Context) -> list[str]:
    project = _project(ctx)
    return [f"{project}_{key}" for key in ctx.manifest.get("retained_volumes") or []]


def verb_retained_volumes(ctx: Context, args: list[str]) -> int:
    """Which volumes of a switched-off model gateway this node holds. `known` are the ones
    its node.json names: a bundle from before a switch names none, and the controller must
    not take that for an empty answer."""
    _no_args(args)
    known = _retained_names(ctx)
    # A listing that fails ends the verb: "no volume" would leave it out of the restore point.
    listed = set(_listing(["docker", "volume", "ls", "-q"])) if known else set()
    found = [name for name in known if name in listed]
    print(json.dumps({"volumes": found, "known": known}), flush=True)
    return 0


def node_volumes(ctx: Context) -> dict[str, list[str]]:
    """Volume name -> the Compose services that mount it, for every volume of this node:
    the core volumes of the profiles that run here and the add-ons placed here."""
    project = _project(ctx)
    profiles = set(ctx.profiles)
    found: dict[str, list[str]] = {}
    for key, owner in backup.resolve_core_volume_owners(ctx.checkout).items():
        if profiles.intersection(owner.profiles):
            found[f"{project}_{key}"] = list(owner.services)
    for name in _retained_names(ctx):
        found[name] = []
    projects = node_addon_projects(ctx)
    for name, path in node_addons(ctx).items():
        for key in backup._top_level_volumes(path / "docker-compose.yml"):
            found[f"{projects.get(name) or path.name}_{key}"] = []
    return found


def _state_dir(ctx: Context, index: str) -> Path:
    states = list(ctx.manifest.get("state_dirs") or [])
    if not index.isdigit() or int(index) >= len(states):
        raise Refused(f"no state directory {index} on node '{ctx.node}'")
    return ctx.config_dir / states[int(index)]


def _addon_dir(ctx: Context, addon: str, index: str) -> tuple[Path, str]:
    name, path = _addon(ctx, f"addon:{addon}")
    env = addon_core_env.interpolation_env(
        common.parse_env_file(ctx.bundle / ".env"),
        common.parse_env_file(ctx.bundle / "addons" / name / ".env"),
        common.parse_env_file(path / ".env"),
    )
    dirs = backup.addon_bind_dirs(path, env, ctx.config_dir)
    if not index.isdigit() or int(index) >= len(dirs):
        raise Refused(f"add-on '{name}' has no data directory {index} on node '{ctx.node}'")
    return dirs[int(index)], node_addon_projects(ctx).get(name) or path.name


def _source(ctx: Context, args: list[str]) -> tuple[str, str, list[str]]:
    """(kind, docker mount source, containers to pause) for a backup or restore target."""
    if len(args) == 2 and args[0] == "volume":
        name = args[1]
        if name not in node_volumes(ctx):
            raise Refused(f"volume '{name}' does not belong to node '{ctx.node}'")
        return "volume", name, _ids(["docker", "ps", "-q", "--filter", f"volume={name}"])
    if len(args) == 2 and args[0] == "state":
        directory = _state_dir(ctx, args[1])
        rel = directory.relative_to(ctx.config_dir).as_posix()
        mounting = [
            s.name
            for s in topology.services_of(ctx.checkout, ctx.services)
            if rel in s.config_mounts()
        ]
        ids: list[str] = []
        for service in mounting:
            ids += _ids(
                [
                    "docker",
                    "ps",
                    "-q",
                    "--filter",
                    f"label=com.docker.compose.project={_project(ctx)}",
                    "--filter",
                    f"label=com.docker.compose.service={service}",
                ]
            )
        return "dir", str(directory), ids
    if len(args) == 3 and args[0] == "binddir":
        directory, project = _addon_dir(ctx, args[1], args[2])
        ids = _ids(
            ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"]
        )
        return "dir", str(directory), ids
    raise Refused("expected: volume NAME | state INDEX | binddir ADDON INDEX")


def _ids(argv: list[str]) -> list[str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in done.stdout.splitlines() if line.strip()]


def _pause(ids: list[str]) -> list[str]:
    """Freeze the writers for the length of an archive, as `backup` does on one host."""
    paused: list[str] = []
    for cid in ids:
        state = _ids(["docker", "inspect", "-f", "{{.State.Status}}", cid])
        if (
            state == ["running"]
            and subprocess.run(
                ["docker", "pause", cid], capture_output=True, timeout=30, check=False
            ).returncode
            == 0
        ):
            paused.append(cid)
    return paused


def _unpause(ids: list[str]) -> None:
    for cid in ids:
        subprocess.run(["docker", "unpause", cid], capture_output=True, timeout=30, check=False)


def verb_backup_stream(ctx: Context, args: list[str]) -> int:
    """An archive of one volume or directory of this node, gzipped tar on stdout."""
    kind, source, writers = _source(ctx, args)
    if (
        kind == "volume"
        and subprocess.run(
            ["docker", "volume", "inspect", source], capture_output=True, timeout=30, check=False
        ).returncode
        != 0
    ):
        print(f"no volume {source} on {ctx.node}", file=sys.stderr, flush=True)
        return EXIT_MISSING
    if kind == "dir" and not Path(source).is_dir():
        print(f"no directory {source} on {ctx.node}", file=sys.stderr, flush=True)
        return EXIT_MISSING
    mount = f"{source}:/source:ro"
    paused = _pause(writers)
    try:
        return ctx.run(
            [
                "docker",
                "run",
                "--rm",
                # keep the clear archive out of the container's json-file log
                "--log-driver=none",
                "-v",
                mount,
                BACKUP_IMAGE,
                "tar",
                "czf",
                "-",
                "-C",
                "/source",
                ".",
            ]
        )
    finally:
        _unpause(paused)


def verb_restore_put(ctx: Context, args: list[str]) -> int:
    """Replace one volume or directory of this node with the archive on stdin. The caller
    has stopped what uses it."""
    kind, source, _writers = _source(ctx, args)
    if kind == "volume":
        subprocess.run(
            ["docker", "volume", "create", source], capture_output=True, timeout=30, check=False
        )
    else:
        Path(source).mkdir(parents=True, exist_ok=True)
    argv = [
        "docker",
        "run",
        "--rm",
        "-i",
        "-v",
        f"{source}:/target",
        BACKUP_IMAGE,
        "sh",
        "-c",
        "rm -rf /target/..?* /target/.[!.]* /target/* 2>/dev/null; tar xzf - -C /target",
    ]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE)  # noqa: S603
    except FileNotFoundError as exc:
        raise Failed("docker not found on this node") from exc
    assert proc.stdin is not None
    total = 0
    try:
        while True:
            chunk = ctx.stdin.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > RESTORE_LIMIT:
                proc.kill()
                raise Refused("restore archive larger than its limit")
            proc.stdin.write(chunk)
    finally:
        if not proc.stdin.closed:
            proc.stdin.close()
    return proc.wait()


def verb_startgate_state(ctx: Context, args: list[str]) -> int:
    """The state of the core start gate, for a restore that replaced Keycloak's database
    under it. `get`: the state file on stdout, nothing without one, exit 4 without the
    volume. `put`: the archive on stdin replaces it, exit 5 while a container uses the
    volume. `journal`: the erasure journal `identity` of this node on stdout, exit 4 without
    one. Nothing else of the volume is read or written: it holds the service's signing key,
    so it is no part of `backup-stream` and `restore-put`."""
    if args not in (["get"], ["put"], ["journal"]):
        raise Refused("startgate-state takes 'get', 'put' or 'journal'")
    if "lifecycle" not in ctx.services:
        raise Refused(f"papaia-lifecycle does not run on node '{ctx.node}'")
    if args == ["journal"]:
        return _identity_journal(ctx)
    volume = f"{_project(ctx)}_{STARTGATE_VOLUME}"

    def listed(done: subprocess.CompletedProcess) -> list[str]:
        # A failed call is no answer: "nothing there" would open the gate on the old state.
        if done.returncode != 0:
            raise Failed(f"{' '.join(done.args[:3])} failed: {done.stderr.strip()}")
        return done.stdout.replace(",", " ").split()

    volumes = subprocess.run(
        ["docker", "volume", "ls", "-q"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if volume not in listed(volumes):
        return EXIT_MISSING
    run = ["docker", "run", "--rm", "--log-driver=none"]
    if args == ["get"]:
        return ctx.run(
            [*run, "-v", f"{volume}:/volume:ro", BACKUP_IMAGE, "sh", "-c", STARTGATE_READ]
        )
    # What the running containers mount, one line per container, names separated by commas.
    mounts = subprocess.run(
        ["docker", "ps", "--no-trunc", "--format", "{{.Mounts}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if volume in listed(mounts):
        return EXIT_BUSY
    archive = ctx.stdin.read(STARTGATE_LIMIT + 1)
    if len(archive) > STARTGATE_LIMIT:
        raise Refused("the state of the start gate is larger than its limit")
    return ctx.run(
        [*run, "-i", "-v", f"{volume}:/volume", BACKUP_IMAGE, "sh", "-c", STARTGATE_WRITE],
        input=archive,
    )


def verb_startgate(ctx: Context, args: list[str]) -> int:
    """The start gate requests that need the identity provider and the running service
    (lib/startgate_unreplayed.py), sent by the controller: one JSON object on stdin, so
    that nothing a person typed is a word of the command. Only on the node of
    papaia-lifecycle; what may be done is decided there."""
    _no_args(args)
    if "lifecycle" not in ctx.services:
        raise Refused(f"papaia-lifecycle does not run on node '{ctx.node}'")
    raw = ctx.stdin.read(STARTGATE_REQUEST_LIMIT + 1)
    if len(raw) > STARTGATE_REQUEST_LIMIT:
        raise Refused("request too large")
    try:
        request = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refused("not a start gate request") from None
    if not isinstance(request, dict) or not isinstance(request.get("action"), str):
        raise Refused("not a start gate request")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ctx.checkout / "tools")
    return ctx.run(
        [
            sys.executable,
            "-m",
            "lib.cli",
            "--repo-root",
            str(ctx.checkout),
            "--config-dir",
            str(ctx.config_dir),
            "startgate-node",
        ],
        env=env,
        input=raw,
    )


def _identity_journal(ctx: Context) -> int:
    target = common.parse_env_file(ctx.bundle / ".env").get("PAPAIA_BACKUP_DIR", "")
    folder = Path(target) / "erasure-journal"
    if not target or not folder.is_dir():
        raise Failed(f"the erasure journal folder {folder} is missing (is the backup target "
                     "mounted?)")
    path = folder / "identity.jsonl"
    if not path.exists():
        return EXIT_MISSING
    try:
        with open(path, "rb") as handle:
            data = handle.read(STARTGATE_LIMIT + 1)
    except OSError as exc:
        raise Failed(f"{path} cannot be read: {exc}") from exc
    if len(data) > STARTGATE_LIMIT:
        raise Failed(f"{path} is larger than its limit")
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0


def verb_upgrade_step(ctx: Context, args: list[str]) -> int:
    """`migrate ID FROM TO`: one release migration whose data lives on this node, run from
    the node's checkout (the target release) with the stack stopped."""
    if len(args) != 4 or args[0] != "migrate":
        raise Refused("expected: migrate ID FROM TO")
    _step, migration_id, from_version, to_version = args
    if not (_VERSION_RE.match(from_version) and _VERSION_RE.match(to_version)):
        raise Refused("FROM and TO must be versions")
    found = {m.id: m for m in migrations.discover(ctx.checkout)}
    migration = found.get(migration_id)
    if migration is None:
        raise Refused(f"no migration {migration_id} in this node's release")
    if migration.runs_with not in ctx.services:
        raise Refused(
            f"migration {migration_id} belongs to '{migration.runs_with or 'the controller'}',"
            f" which does not run on '{ctx.node}'"
        )
    materialize(ctx)
    env = dict(os.environ)
    env.update(
        PAPAIA_CONFIG_DIR=str(ctx.config_dir),
        PAPAIA_REPO_ROOT=str(ctx.checkout),
        PAPAIA_FROM_VERSION=from_version,
        PAPAIA_TO_VERSION=to_version,
        PAPAIA_MIGRATION_VERSION=migration.version,
        PYTHONPATH=str(ctx.checkout / "tools"),
    )
    interpreter = ["bash"] if migration.kind == "sh" else [sys.executable]
    return ctx.run([*interpreter, str(migration.path)], env=env, cwd=str(ctx.checkout))


def _no_args(args: list[str]) -> None:
    if args:
        raise Refused("this verb takes no arguments")


Verb = Callable[[Context, list[str]], int]

VERBS: dict[str, Verb] = {
    "ping": verb_ping,
    "version": verb_version,
    "status": verb_status,
    "doctor": verb_doctor,
    "links": verb_links,
    "compose-up": verb_compose_up,
    "compose-down": verb_compose_down,
    "compose-stop": verb_compose_stop,
    "compose-prune": verb_compose_prune,
    "gateway-prune": verb_gateway_prune,
    "compose-restart": verb_compose_restart,
    "gateway-reload": verb_gateway_reload,
    "compose-ps": verb_compose_ps,
    "compose-pull": verb_compose_pull,
    "compose-logs": verb_compose_logs,
    "bundle-put": verb_bundle_put,
    "checkout-put": verb_checkout_put,
    "image-load": verb_image_load,
    "hook": verb_hook,
    "client-keys": verb_client_keys,
    "audit-outbox-read": verb_audit_outbox_read,
    "audit-outbox-drop": verb_audit_outbox_drop,
    "model-admin": verb_model_admin,
    "retained-volumes": verb_retained_volumes,
    "backup-stream": verb_backup_stream,
    "restore-put": verb_restore_put,
    "startgate": verb_startgate,
    "startgate-state": verb_startgate_state,
    "upgrade-step": verb_upgrade_step,
}


# ─────────────────────────────────────────────────────────────────────────
# entry point
# ─────────────────────────────────────────────────────────────────────────


def audit(ctx: Context, words: list[str], code: int, started: float) -> None:
    client = (os.environ.get("SSH_CLIENT") or "local").split()[0]
    line = (
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}"
        f" node={ctx.node} client={client} verb={words[0] if words else '-'}"
        f" args={','.join(words[1:]) or '-'} rc={code}"
        f" duration={time.monotonic() - started:.1f}s\n"
    )
    try:
        ctx.audit_log.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(ctx.audit_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass  # A full disk must not turn a finished command into a failed one.


def execute(ctx: Context, raw: str | None) -> int:
    started = time.monotonic()
    words: list[str] = []
    code = 130  # what the audit line says when an interrupt ends the call
    try:
        words = parse_command(raw)
        verb = VERBS.get(words[0])
        if verb is None:
            raise Refused(f"unknown verb '{words[0]}' (one of {', '.join(VERBS)})")
        code = verb(ctx, words[1:])
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr, flush=True)
        code = 2
    except Failed as exc:
        print(f"failed: {exc}", file=sys.stderr, flush=True)
        code = 3
    except Exception as exc:  # noqa: BLE001 - every call ends with an exit code and an audit line
        print(f"failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        code = 3
    except Terminated as exc:
        code = exc.code
    finally:
        audit(ctx, words, code, started)
    return code


class Terminated(BaseException):
    """SIGTERM or SIGHUP, for instance a dropped SSH session: the call still gets its audit
    line. A BaseException, so that no verb's error handling takes it for a failure."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.code = 128 + signum


def _on_signal(signum: int, _frame: object) -> None:
    raise Terminated(signum)


def main(argv: list[str] | None = None) -> int:
    try:
        ctx = context_from_args(argv)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGHUP, _on_signal)
    # Many systems let the account's own group write (002). Folders of a bundle must not:
    # the keys of an add-on are not taken from one that others may change.
    os.umask(0o022)
    return execute(ctx, os.environ.get("SSH_ORIGINAL_COMMAND"))


if __name__ == "__main__":
    sys.exit(main())

"""The platform PKI: one CA per installation for TLS between its services (ADR 0019).

Contract `papaia.platform-pki/1` (docs/pki.md). Modules ask for certificates in the `pki:`
block of their manifest (contract generation 11); a core module asks in a `pki.yaml` next
to its compose file. papaia-ctl issues them with the host's openssl into

    <config>/pki/ca/ca.key, ca.crt, chain.crt, active.json   the active CA; only papaia-ctl
    <config>/pki/ca/next.key, next.crt, next-chain.crt, next.json   reads it: a staged CA
    <config>/pki/ca/retired.json                                    and the retired ones
    <config>/pki/ca-bundle.crt, inventory.json
    <config>/pki/<module>/<service>/{ca.crt, tls.crt, tls.key, client.crt, client.key,
                                     generation, request.json}
    <config>/pki/external/...        PAPAIA_PKI_MODE=external: the operator's certificates

and keeps the one trust bundle of the installation, `<config>/certs/trust/ca-bundle.pem`:
the platform CA plus the company roots the operator imported (`setup --ca-bundle`). A
service that needs it mounts it read-only; of the core only LiteLLM reads it, from its
mount of `certs`, for a declared inference host (lib/hosted_model.py).

Every run is idempotent: it issues what is missing, renews a leaf once two thirds of its
lifetime have passed or its request or CA changed, and removes what is no longer asked
for. Each of these writes is one `papaia.audit/1` row; a run with nothing to do writes
nothing.

A new CA comes in two steps (`pki rotate-ca`, or on its own a year before the CA ends):
it is staged, so every bundle trusts it next to the active one, and becomes the active
CA, issuing every leaf again, on the next `rotate-ca` or STAGE_DAYS later. The CA it
replaces stays in the bundles until its last leaf has ended. The staged CA can be an
intermediate of the company PKI (`rotate-ca --cert --key --chain`); its root goes into
the bundles, its chain into every leaf. With PAPAIA_PKI_MODE=external papaia-ctl issues
nothing and installs a complete set of certificates issued elsewhere.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import common, config_owner, deployment, direct_ports, realm_sync, security_profile

FORMAT = "papaia.platform-pki/1"
LEAF_DAYS = 90
# A leaf is renewed when a third of its lifetime is left (30 of 90 days).
RENEW_LEFT_DAYS = 30
CA_DAYS = 3650
# A year before the CA ends a new one is staged, so no leaf outlives its issuer.
CA_RENEW_LEFT_DAYS = 365
# A staged CA becomes the active one on its own once it has been in every bundle this
# long: a leaf is renewed with 30 days left, so a service restarted to load its own new
# leaf has loaded the staged CA by then too. `pki rotate-ca` run again does it at once.
STAGE_DAYS = 30
# `pki status` and `doctor certs`: a leaf with fewer days left, or the active or staged CA
# with fewer than CA_WARN_DAYS, needs a look; under FAIL_DAYS `doctor` fails.
LEAF_WARN_DAYS = 14
CA_WARN_DAYS = 90
FAIL_DAYS = 7
# Root `.env`: `issue` (default) or `external` for certificates issued outside papAIa.
MODE_KEY = "PAPAIA_PKI_MODE"
MODES = ("issue", "external")
# Where the operator puts the certificates of `external` mode, below the PKI directory.
EXTERNAL_DIR = "external"
# An imported RSA CA key needs at least this many bits.
MIN_RSA_BITS = 3072
CORE_MODULE = "core"
CORE_REQUEST_FILE = "pki.yaml"
# The edge CA's own directory (lib/edge_pki.py, ADR 0035); the platform PKI leaves it alone.
EDGE_DIR = "edge"
# Names an add-on cannot use: they are directories of the layout or the core's.
RESERVED_MODULES = frozenset({"ca", EDGE_DIR, CORE_MODULE, EXTERNAL_DIR})
MAX_SERVICES = 64
MAX_DNS = 32
# Profiles a core request's client certificate may additionally depend on.
MAX_PROFILES = 8
MAX_BUNDLE_BYTES = 1024 * 1024
MAX_UID = 2**31 - 1
# How long a run waits for another one (`certs renew` from a timer, `start`, `addon start`).
LOCK_WAIT_SECONDS = 120.0

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
# A name is matched to the very end of the string.
_LABEL_RE = re.compile(rf"^{_LABEL}\Z")
_DNS_RE = re.compile(rf"^(?=.{{1,253}}\Z){_LABEL}(\.{_LABEL})*\Z")
_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----"
)
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class PkiError(Exception):
    """A request, a bundle or a step of the PKI that cannot be used. The message says why."""


class ComposeUnknown(PkiError):
    """The services of an add-on's compose file cannot be determined, so what it asks for
    cannot be judged: neither refused nor accepted."""


@dataclass(frozen=True)
class ServiceRequest:
    module: str
    name: str
    # The numeric user of the service; None: the user that runs papaia-ctl.
    uid: int | None
    dns: tuple[str, ...] = ()
    client: bool = False
    # Why the request is held back: not issued, not renewed. Unless `keep` is set, the files
    # it has already are put aside (`_set_aside`); with `keep` they stay where they are.
    hold: str = ""
    keep: bool = False

    @property
    def label(self) -> str:
        return f"{self.module}/{self.name}"


@dataclass
class Result:
    issued: list[str] = field(default_factory=list)
    renewed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    # Services whose bundle changed (a CA left or joined it), certificates unchanged.
    bundle_updated: list[str] = field(default_factory=list)
    ca: str | None = None
    warnings: list[str] = field(default_factory=list)
    # Run as root: services whose existing files went to their user (nothing was issued).
    handed_over: list[str] = field(default_factory=list)

    @property
    def changed(self) -> list[str]:
        return [*self.issued, *self.renewed, *self.removed]


@dataclass(frozen=True)
class CaImport:
    """A CA of the company PKI to stage (`pki rotate-ca --cert --key --chain`), checked by
    `check_import`: its certificate, its key and the chain up to the root ("" when the CA
    is self-signed)."""

    cert: str
    key: str
    chain: str = ""


def mode(root_env: dict[str, str]) -> str:
    """The PKI mode of the root `.env`: `issue` or `external`."""
    value = (root_env.get(MODE_KEY) or MODES[0]).strip()
    if value not in MODES:
        raise PkiError(f"{MODE_KEY}={value}: use one of {', '.join(MODES)}")
    return value


def pki_dir(config_dir: Path) -> Path:
    return config_dir / "pki"


def trust_bundle_path(config_dir: Path) -> Path:
    """The one place of the trust anchors (BE-04)."""
    return config_dir / "certs" / "trust" / "ca-bundle.pem"


def lock_path(config_dir: Path) -> Path:
    """The file every writing run holds an exclusive lock on."""
    return pki_dir(config_dir) / ".lock"


@contextlib.contextmanager
def _locked(config_dir: Path):
    """One writing run at a time per installation; PkiError after LOCK_WAIT_SECONDS."""
    path = lock_path(config_dir)
    common.ensure_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise PkiError(
                        f"another papaia-ctl run holds {path}; try again once it has ended"
                    ) from None
                time.sleep(0.1)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _company_path(config_dir: Path) -> Path:
    return config_dir / "certs" / "trust" / "company.pem"


# ─────────────────────────────────────────────────────────────────────────
# requests
# ─────────────────────────────────────────────────────────────────────────


def _unknown(where: str, entry: dict, allowed: set[str]) -> None:
    unknown = sorted(map(str, set(entry) - allowed))  # keys of YAML need not be text
    if unknown:
        raise PkiError(f"{where} has unknown keys: {', '.join(unknown)}")


def _client_wanted(value: object, where: str, addon: bool, profiles: set[str] | None) -> bool:
    """`client` of one service: true or false; in a core request also
    `{with_profiles: [...]}`, a client certificate only while every named profile is on as
    well (None: the profiles are not known, as when only server names are read)."""
    if isinstance(value, bool):
        return value
    if addon or not isinstance(value, dict):
        raise PkiError(f"{where}.client must be true or false")
    _unknown(f"{where}.client", value, {"with_profiles"})
    names = value.get("with_profiles")
    if (
        not isinstance(names, list)
        or not 1 <= len(names) <= MAX_PROFILES
        or not all(isinstance(n, str) and _LABEL_RE.match(n) for n in names)
    ):
        raise PkiError(
            f"{where}.client.with_profiles must list 1 to {MAX_PROFILES} profile names"
        )
    return profiles is not None and set(names) <= profiles


# Single labels every host knows for itself: no add-on holds a certificate for one.
_SPECIAL_LABELS = frozenset({"localhost", "ip6-localhost", "ip6-loopback", "broadcasthost"})
# A label a resolver reads as a number, and so as an address: decimal or `0x`.
_NUMBER_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")


def _plain_label(value: object) -> bool:
    """Whether `value` is one DNS label that cannot be part of a public name or an address: no
    dot (so no public suffix and no IP literal), no wildcard, no upper case, no trailing dot
    (all of them fail `_LABEL_RE`), no number (`127` or `0x7f000001` is an address for a
    resolver) and not an IDNA or punycode label (`xn--`, or `--` in its third and fourth
    place), not a name every host has for itself (`localhost`)."""
    return (
        isinstance(value, str)
        and _LABEL_RE.match(value) is not None
        and not _NUMBER_RE.fullmatch(value)
        and value[2:4] != "--"
        and value not in _SPECIAL_LABELS
    )


# The holder of the host names of the installation, and the settings of the root `.env` that
# name one: what answers there is the platform's, so no add-on holds a certificate for it.
_INSTALLATION = "the installation"
_HOST_SETTINGS = (
    "PAPAIA_HOST",
    "AUTH_HOST",
    "NPM_ADMIN_HOST",
    "DOMAIN_SERVER",
    "LITELLM_PUBLIC_URL",
    "AGENTGATEWAY_PUBLIC_URL",
    "LOCALAI_PUBLIC_URL",
    "MANAGER_PUBLIC_URL",
    "QDRANT_PUBLIC_URL",
    "ME_PUBLIC_URL",
    "WORK_PUBLIC_URL",
)


def _host_names(root_env: Mapping) -> set[str]:
    """The host names `_HOST_SETTINGS` give, each a URL or a bare host."""
    found = set()
    for key in _HOST_SETTINGS:
        value = str(root_env.get(key) or "").strip()
        try:
            host = urlsplit(value if "//" in value else f"//{value}").hostname
        except ValueError:
            continue  # a value that is no URL names no host; `doctor` reports on settings
        if host:
            found.add(host)
    return found


def _own_name(value: str, module: str, services: set[object]) -> bool:
    """Whether an add-on `module` may have a server certificate for the DNS name `value`:
    one plain label (`_plain_label`) that is the name of one of its own services or a name one
    of them declares for itself in its compose file (an alias, `services` holds both) or its
    own name, and nothing else. A prefix (`<module>-`) would let an add-on take the
    names another one may want later (`foo` takes `foo-bar-api`, and the add-on `foo-bar` is
    then refused). A certificate of the platform CA proves the name of a service, and the
    core's services trust the platform CA next to the public roots for calls to the outside:
    a name with a dot, which could be a public one, is never an add-on's, and neither is the
    name of a core service or of another module."""
    return _plain_label(value) and (value in services or value == module)


def parse_request(
    block: object,
    module: str,
    source: str,
    *,
    addon: bool = False,
    profiles: set[str] | None = None,
    compose: Collection[str] | None = None,
    aliases: Collection[str] = (),
    taken: Collection[str] = (),
    judge_names: bool = True,
) -> list[ServiceRequest]:
    """The service requests of one `pki:` block; `source` names the file in messages.
    `profiles` are the active profiles a core request's `client.with_profiles` is held to.

    For an add-on, `compose` are the services its compose file declares, `aliases` the names
    its services declare for themselves there, and `taken` the names
    the core and the other modules hold (`taken_names`, name to holder): a request names a
    service of the add-on, and neither it nor a DNS name of it is a taken name. Without
    `compose` the block alone is judged (a manifest read without its folder). Without
    `judge_names` an add-on's block is read for its structure only, whatever names it asks
    for."""
    if not _LABEL_RE.match(module) or (addon and module in RESERVED_MODULES):
        raise PkiError(f"{source}: '{module}' cannot name a module directory of the PKI")
    if block is None:
        return []
    if not isinstance(block, dict):
        raise PkiError(f"{source}: `pki` must be a mapping with a `services` list")
    _unknown(f"{source}: pki", block, {"services"})
    services = block.get("services") or []
    if not isinstance(services, list) or len(services) > MAX_SERVICES:
        raise PkiError(f"{source}: `pki.services` must be a list of at most {MAX_SERVICES}")
    own_services = (
        set(compose) if compose is not None
        else {e["name"] for e in services
              if isinstance(e, dict) and isinstance(e.get("name"), str)}
    )
    held = (
        taken if isinstance(taken, Mapping)
        else dict.fromkeys(taken, "the core or another module")
    )
    found: list[ServiceRequest] = []
    for index, entry in enumerate(services):
        where = f"{source}: pki.services[{index}]"
        if not isinstance(entry, dict):
            raise PkiError(f"{where} must be a mapping")
        _unknown(where, entry, {"name", "uid", "server", "client"})
        name = entry.get("name")
        if not isinstance(name, str) or not _LABEL_RE.match(name):
            raise PkiError(f"{where}.name must be a DNS label (a-z, 0-9, -), not {name!r}")
        if any(r.name == name for r in found):
            raise PkiError(f"{where}.name '{name}' is requested twice")
        if addon and judge_names and not _plain_label(name):
            raise PkiError(
                f"{where}.name '{name}' cannot be the name of a certificate of the platform CA: "
                "a service name is one plain label, not a number, no `xn--`"
            )
        if addon and judge_names and compose is not None and name not in own_services:
            raise PkiError(f"{where}.name '{name}' is no service of the add-on's compose file")
        if addon and judge_names and name in held:
            what = (
                f"a host name of {_INSTALLATION}" if held[name] == _INSTALLATION
                else f"the name of a service of {held[name]}"
            )
            raise PkiError(
                f"{where}.name '{name}' is {what}; an add-on holds certificates for its own "
                "names only"
            )
        uid = entry.get("uid")
        if uid is not None and (
            isinstance(uid, bool) or not isinstance(uid, int) or not 0 <= uid <= MAX_UID
        ):
            raise PkiError(f"{where}.uid must be the numeric user of the service, not {uid!r}")
        client = _client_wanted(entry.get("client", False), where, addon, profiles)
        dns: list[str] = []
        server = entry.get("server")
        if server is not None:
            if not isinstance(server, dict):
                raise PkiError(f"{where}.server must be a mapping with a `dns` list")
            _unknown(f"{where}.server", server, {"dns"})
            names = server.get("dns")
            if not isinstance(names, list) or not names or len(names) > MAX_DNS:
                raise PkiError(
                    f"{where}.server.dns must list at least one, at most {MAX_DNS} names"
                )
            for value in names:
                if not isinstance(value, str) or not _DNS_RE.match(value):
                    raise PkiError(f"{where}.server.dns: {value!r} is not a DNS name")
                # Without the compose file (a manifest read without its folder) the block alone
                # is judged: whether a name is the add-on's own is for the run that has it.
                if addon and judge_names and (
                    value in held
                    or not _plain_label(value)
                    or (
                        compose is not None
                        and not _own_name(value, module, own_services | set(aliases))
                    )
                ):
                    whose = f"; {value!r} is a name of {held[value]}" if value in held else ""
                    raise PkiError(
                        f"{where}.server.dns: {value!r} is not a name of add-on '{module}'; an "
                        "add-on asks for the names of the services of its compose file, its "
                        "own name, each one plain label (no dot, no wildcard, no number, "
                        "no punycode), none of them a "
                        f"name the core or another module holds (docs/pki.md){whose}"
                    )
                if value not in dns:
                    dns.append(value)
        if not dns and not client:
            if server is None and isinstance(entry.get("client"), dict):
                # A client certificate only, for profiles that are not all on: nothing to
                # issue now (the ingester's certificate for the connection registry).
                continue
            raise PkiError(f"{where} needs a server, a client certificate or both")
        found.append(ServiceRequest(module, name, uid, tuple(dns), client))
    return found


def core_requests(repo_root: Path, profiles: set[str]) -> list[ServiceRequest]:
    """Requests of core modules: `src/**/pki.yaml` with the `pki:` block, an optional
    `profile` it belongs to (always on without one) and an optional `module` name. A
    service's client certificate may depend on further profiles (`client.with_profiles`)."""
    found: list[ServiceRequest] = []
    for path in sorted((repo_root / "src").rglob(CORE_REQUEST_FILE)):
        source = path.relative_to(repo_root).as_posix()
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise PkiError(f"{source} is not valid YAML: {exc}") from exc
        if not isinstance(doc, dict):
            raise PkiError(f"{source} must be a mapping")
        _unknown(source, doc, {"profile", "module", "pki"})
        profile = doc.get("profile")
        if profile is not None and profile not in profiles:
            continue
        found += parse_request(
            doc.get("pki"), str(doc.get("module") or CORE_MODULE), source, profiles=profiles
        )
    return found


def request_context(
    name: str,
    addon_path: Path | None,
    config_dir: Path | None,
    repo_root: Path | None,
    by_precedence: bool = False,
    root_env: Mapping | None = None,
) -> dict:
    """The `compose` and `taken` arguments of `parse_request` for add-on `name`: what its
    compose file declares and what the core and the other modules hold. Empty where the
    caller does not know the folder or the installation. ComposeUnknown when the compose
    file cannot be read: the names cannot be judged then. `by_precedence`: only the add-ons
    that precede this one count as holders (`taken_names`)."""
    found: dict = {}
    if addon_path is not None:
        services, aliases, why = _compose_names(addon_path)
        if why:
            raise ComposeUnknown(
                f"add-on '{name}': the services of its compose file cannot be determined "
                f"({why}), so the names it asks certificates for cannot be judged"
            )
        found["compose"] = services
        found["aliases"] = aliases
    if config_dir is not None and repo_root is not None:
        found["taken"] = taken_names(
            config_dir, repo_root, name, by_precedence=by_precedence, root_env=root_env
        )
    return found


# How many `include:` levels and files of an add-on's compose file are followed, and how large
# one of them may be: only regular files inside the add-on's folder.
_INCLUDE_DEPTH = 8
_INCLUDE_FILES = 64
_COMPOSE_BYTES = 1024 * 1024


def _compose_names(addon_path: Path) -> tuple[set[str], set[str], str]:
    """The services of the compose file in `addon_path` with those of the files it includes,
    as Compose reads it: `!override` is read as its value, and a key under `!reset` is not
    there, so a service `evil: !reset {}` is not one of the add-on's
    (`direct_ports.compose_document` with `as_compose`, the loader the core uses for the
    compose files of add-ons) and `include:` is followed. (None, why) when they cannot be
    determined: a file
    that cannot be read or parsed, an `include:` that is no list, or one that names a file
    that is not there, is no regular file, lies outside the add-on's folder (symbolic links
    resolved) or is too large, a remote one or a path with a variable."""
    services: set[str] = set()
    found_aliases: set[str] = set()
    seen: set[Path] = set()

    def read(path: Path, depth: int) -> str:
        real = path.resolve()  # symbolic links followed: what counts is where the file is
        if real in seen:
            return ""
        seen.add(real)
        if depth > _INCLUDE_DEPTH:
            return f"`include` goes deeper than {_INCLUDE_DEPTH} files"
        if len(seen) > _INCLUDE_FILES:
            return f"`include` names more than {_INCLUDE_FILES} files"
        if real != top and top not in real.parents:
            return f"{path.name} is outside the folder of the add-on"
        try:
            info = real.stat()  # a stat never blocks, as opening a FIFO would
        except OSError as exc:
            return f"{path.name}: {exc.strerror or type(exc).__name__}"
        if not stat.S_ISREG(info.st_mode):
            return f"{path.name} is not a regular file"
        if info.st_size > _COMPOSE_BYTES:
            return f"{path.name} is larger than {_COMPOSE_BYTES} bytes"
        try:
            doc = direct_ports.compose_document(real, as_compose=True)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            return f"{path.name}: {(str(exc).splitlines() or [type(exc).__name__])[0]}"
        if not isinstance(doc, dict):
            return f"{path.name} is not a mapping"
        found = doc.get("services")
        if found is not None and not isinstance(found, dict):
            return f"{path.name}: `services` is not a mapping"
        services.update(str(key) for key in found or ())
        for body in (found or {}).values():
            found_aliases.update(_service_aliases(body))
        listed = doc.get("include")
        if listed is None:
            return ""
        if not isinstance(listed, list):
            return f"{path.name}: `include` is not a list"
        for entry in listed:
            target = entry.get("path") if isinstance(entry, dict) else entry
            for written in target if isinstance(target, list) else [target]:
                if not isinstance(written, str) or not written or "$" in written or (
                    "://" in written or written.startswith("git@")
                ):
                    return f"{path.name}: the include {written!r} cannot be followed"
                problem = read(real.parent / written, depth + 1)
                if problem:
                    return problem
        return ""

    try:
        top = addon_path.resolve()
        problem = read(addon_path / "docker-compose.yml", 0)
    except Exception as exc:
        # Whatever the file system or the parser makes of the files of one add-on stays
        # with it: the YAML constructors raise more than parse errors.
        problem = f"docker-compose.yml cannot be read ({type(exc).__name__})"
    return (set(), set(), problem) if problem else (services, found_aliases, "")


def _read_compose(addon_path: Path) -> tuple[set[str] | None, str]:
    """The services of the add-on's compose file (`_compose_names`), or (None, why)."""
    services, _, problem = _compose_names(addon_path)
    return (None, problem) if problem else (services, "")


def compose_services(addon_path: Path) -> set[str] | None:
    """The services of an add-on's compose file (`_read_compose`); None when they cannot be
    determined."""
    return _read_compose(addon_path)[0]


def compose_aliases(addon_path: Path) -> set[str]:
    """The names the services of an add-on's compose file answer to besides their own: the
    aliases on their networks, `container_name` and `hostname` (`${VAR:-default}` read as the
    default). Empty where the file cannot be read."""
    _, aliases, problem = _compose_names(addon_path)
    return set() if problem else aliases


def _installed(
    config_dir: Path, repo_root: Path, exclude: str = ""
) -> list[tuple[str, Path, bool]]:
    """Name, folder and place of every installed add-on that holds names: the add-ons of the
    deployment that are active, so neither one that was only removed (`addon remove` keeps
    its entry, inactive) nor `exclude`, the add-on asking. The place is whether it is listed
    before `exclude` (True for all where that is not listed): the order of `deployment.yaml`,
    which is the order of the first installation, an add-on installed again keeping its place."""
    found: list[tuple[str, Path, bool]] = []
    passed = False
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        other = entry.get("name")
        if not other or not entry.get("path"):
            continue
        if other == exclude:
            passed = True
            continue
        found.append((str(other), deployment.resolve_addon_path(entry, repo_root), not passed))
    return found


def _counts(entry: dict) -> bool:
    """Whether the certificates of an inventory entry are in use: issued, or held back with
    the files left where they are (`keep`)."""
    return entry.get("state") != "held" or bool(entry.get("keep"))


def _in_use(config_dir: Path) -> list[dict]:
    """The entries of the inventory whose certificates are in use (`_counts`)."""
    return [
        entry for entry in (read_inventory(config_dir) or {}).get("services") or []
        if isinstance(entry, dict) and _counts(entry)
    ]


def _issued(config_dir: Path) -> dict[str, set[str]]:
    """Module -> the names it has a certificate in use for, from the PKI's own record (the
    inventory): the names of its requests and their DNS names."""
    found: dict[str, set[str]] = {}
    for service in _in_use(config_dir):
        names = found.setdefault(str(service.get("module")), set())
        names.add(str(service.get("name")))
        names.update(str(n) for n in service.get("dns") or [])
    return found


def _manifest(folder: Path) -> tuple[dict | None, str | None]:
    """The manifest of an add-on (`deployment.load_addon_manifest`), or (None, why) for any
    file that cannot be read as a mapping: what is wrong with one add-on's file must not
    stop the certificates of the others."""
    path = folder / "papaia-app.yaml"
    try:
        manifest, reason = deployment.load_addon_manifest(folder)
    except Exception as exc:  # as in `_compose_names`: any fault of one add-on's file
        return None, f"{path} cannot be read ({type(exc).__name__})."
    if manifest is not None and not isinstance(manifest, dict):
        return None, f"{path} is not a mapping."
    return manifest, reason


def _yielding(
    config_dir: Path, exclude: str, by_precedence: bool
) -> Callable[[str, bool, str], bool]:
    """Whether the name `n` of add-on `other` (listed `earlier` than `exclude`) is one the
    asking add-on gives way to. Without `by_precedence` (an install, an upgrade, a rollback:
    the asking add-on is the newcomer) it gives way to every other. Otherwise the one that has
    a certificate issued for the name keeps it, whatever the order of `deployment.yaml` says
    (an edit or a restore can reorder it); only where both or neither have one the earlier
    add-on keeps it."""
    issued = _issued(config_dir) if by_precedence else {}

    def gives_way(other: str, earlier: bool, n: str) -> bool:
        if not by_precedence:
            return True
        theirs, mine = n in issued.get(other, ()), n in issued.get(exclude, ())
        return theirs if theirs != mine else earlier

    return gives_way


def holders(
    config_dir: Path,
    repo_root: Path,
    exclude: str = "",
    *,
    server_only: bool = False,
    by_precedence: bool = False,
) -> dict[str, str]:
    """The names something already holds a certificate request for, with who: the core's own
    PKI requests (whichever profile is on) and those of every other installed add-on
    (`_installed`; `exclude` is the add-on itself). `server_only`: only the names of requests
    that ask for a server certificate, the names a client of the platform trusts a server
    for; a request for a client certificate alone names a client, not a server."""
    found: dict[str, str] = {}
    for path in sorted((repo_root / "src").rglob(CORE_REQUEST_FILE)):
        doc = _safe_yaml(path)
        block = doc.get("pki") if isinstance(doc, dict) else None
        for name in sorted(_requested_names(block, server_only)):
            found.setdefault(name, "the core")
    gives_way = _yielding(config_dir, exclude, by_precedence)
    for other, folder, earlier in _installed(config_dir, repo_root, exclude):
        manifest, _ = _manifest(folder)
        if manifest is None:
            # Nothing says what it asks for now: what it has certificates for stays its own.
            requested = _recorded_names(config_dir, other, server_only)
        else:
            requested = _requested_names(manifest.get("pki"), server_only)
        for name in sorted(requested):
            if gives_way(other, earlier, name):
                found.setdefault(name, f"add-on '{other}'")
    return found


def _recorded_names(config_dir: Path, module: str, server_only: bool) -> set[str]:
    """The names of the certificates of `module` that are in use, as `_requested_names`
    gives those of a block."""
    found: set[str] = set()
    for entry in _in_use(config_dir):
        dns = entry.get("dns") or []
        if entry.get("module") == module and (dns or not server_only):
            found |= {str(entry.get("name")), *map(str, dns)}
    return found


def core_names(repo_root: Path) -> set[str]:
    """The names the core itself holds: its catalogue, the names its own PKI requests carry
    (whichever profile is on) and the services of its compose files."""
    from . import topology

    names: set[str] = set(topology.CATALOGUE)
    for path in sorted((repo_root / "src").rglob(CORE_REQUEST_FILE)):
        doc = _safe_yaml(path)
        names |= _requested_names(doc.get("pki") if isinstance(doc, dict) else None)
    for path in sorted((repo_root / "src").rglob("docker-compose*.yml")):
        try:
            doc = direct_ports.compose_document(path, as_compose=True)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            doc = None
        services = doc.get("services") if isinstance(doc, dict) else None
        if isinstance(services, dict):
            names |= {str(k) for k in services}
            for body in services.values():
                names |= _service_aliases(body)
    return names


_DEFAULT_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}")


def _service_aliases(body: object) -> set[str]:
    """The other names a service of the core answers to: its `container_name`, its `hostname`
    and the aliases it has on its networks (`${VAR:-default}` read as its default). A name
    another server is called by on a shared network must not be one an add-on holds a
    certificate for."""
    if not isinstance(body, dict):
        return set()
    found: list[object] = [body.get("container_name"), body.get("hostname")]
    networks = body.get("networks")
    for value in networks.values() if isinstance(networks, dict) else ():
        aliases = value.get("aliases") if isinstance(value, dict) else None
        found += aliases if isinstance(aliases, list) else []
    names = set()
    for item in found:
        if isinstance(item, str):
            name = _DEFAULT_RE.sub(r"\1", item)
            if _LABEL_RE.match(name) or _DNS_RE.match(name):
                names.add(name)
    return names


def taken_names(
    config_dir: Path,
    repo_root: Path,
    exclude: str = "",
    by_precedence: bool = False,
    root_env: Mapping | None = None,
) -> dict[str, str]:
    """The service and DNS names an add-on must not hold a certificate for, each with its
    holder: the names the core holds (its catalogue, its compose files, its PKI requests),
    the host names of the installation (`_host_names` of `root_env`), the names another
    add-on holds a request for (`holders`) and the services of its compose file
    (`_compose_names`, aliases included). Only the add-ons `_installed` hold names;
    `exclude` is the add-on itself. With `by_precedence` (a run that issues, not an install)
    of two add-ons with a name in common the one with a certificate issued for it keeps the
    name, or else the earlier one: the other gives way and the holder is not affected.
    An add-on's name for its own certificate can then never be one a client of the platform
    already trusts for another server, and a client certificate's name (`CN`) is that of one
    service only."""
    names = dict.fromkeys(core_names(repo_root), "the core")
    for name in sorted(_host_names(root_env or {})):
        names.setdefault(name, _INSTALLATION)
    for name, who in holders(config_dir, repo_root, exclude, by_precedence=by_precedence).items():
        names.setdefault(name, who)
    gives_way = _yielding(config_dir, exclude, by_precedence)
    for other, folder, earlier in _installed(config_dir, repo_root, exclude):
        for service in sorted((compose_services(folder) or set()) | compose_aliases(folder)):
            if gives_way(other, earlier, service):
                names.setdefault(service, f"add-on '{other}'")
    return names


def newcomer_refusal(
    name: str, addon_path: Path, config_dir: Path, repo_root: Path
) -> str | None:
    """Why a service of the add-on being installed, upgraded or rolled back cannot be: a name
    it answers to is one the core or another installed add-on holds a server certificate
    request for. The add-on asking is the newcomer and gives way, whichever was installed
    first. A service named like a request for a client certificate alone is no conflict: the
    name of a client is not one a server is trusted for. Nor is another name of a service
    (alias, `container_name`, `hostname`) that is one of the core's: a relay declares such a
    name to reach the core. What the add-on may ask for under these names is a separate rule
    (`parse_request`: none of the names taken)."""
    held = holders(config_dir, repo_root, name, server_only=True)
    for service in sorted(compose_services(addon_path) or ()):
        if service in held:
            return (
                f"service '{service}' of add-on '{name}' has the name of a server certificate "
                f"request of {held[service]}; an add-on installed or upgraded later gives way, "
                f"so rename the service (docs/pki.md)"
            )
    for alias in sorted(compose_aliases(addon_path)):
        if alias in held and held[alias] != "the core":
            return (
                f"a service of add-on '{name}' answers to '{alias}' (alias, container_name or "
                f"hostname), the name of a server certificate request of {held[alias]}; an "
                f"add-on installed or upgraded later gives way, so change that name "
                f"(docs/pki.md)"
            )
    return None


def _safe_yaml(path: Path) -> object:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None


def _requested_names(block: object, server_only: bool = False) -> set[str]:
    """The service names and DNS names a `pki:` block asks for, read without judging it;
    with `server_only` those of the requests for a server certificate."""
    found: set[str] = set()
    services = block.get("services") if isinstance(block, dict) else None
    for entry in services if isinstance(services, list) else ():
        if not isinstance(entry, dict):
            continue
        server = entry.get("server")
        if server_only and not isinstance(server, dict):
            continue
        if isinstance(entry.get("name"), str):
            found.add(entry["name"])
        names = server.get("dns") if isinstance(server, dict) else None
        found |= {n for n in names if isinstance(n, str)} if isinstance(names, list) else set()
    return found


def _profile_refusal(name: str, manifest: dict, strict: bool) -> str | None:
    if strict and not manifest.get("pki"):
        return (
            f"add-on '{name}' declares no `pki:` request; the kritis security profile "
            "requires every add-on to request certificates of the platform PKI (docs/pki.md)"
        )
    return None


def addon_refusal(
    name: str,
    manifest: dict,
    root_env: dict,
    *,
    addon_path: Path | None = None,
    config_dir: Path | None = None,
    repo_root: Path | None = None,
    newcomer: bool = False,
) -> str | None:
    """Why an add-on cannot be installed, upgraded or started under this installation's
    security profile, or None. A malformed `pki:` block is refused under every profile. With
    `addon_path` the request is judged against the add-on's compose file (refused where the
    file cannot be read), and with `config_dir` and `repo_root` against the names the core
    and the other modules hold. A `newcomer` (install, upgrade) also gives way to the
    certificate requests of the others, and to every other add-on whichever was installed
    first."""
    if not isinstance(manifest, dict):
        return f"{name}/papaia-app.yaml is not a mapping"
    try:
        profile = security_profile.load(root_env)
        block = manifest.get("pki")
        parse_request(
            block, name, f"{name}/papaia-app.yaml", addon=True,
            **(
                request_context(
                    name, addon_path, config_dir, repo_root,
                    by_precedence=not newcomer, root_env=root_env,
                )
                if block else {}
            ),
        )
    except (security_profile.ProfileError, PkiError) as exc:
        return str(exc)
    if newcomer and addon_path is not None and config_dir is not None and repo_root is not None:
        conflict = newcomer_refusal(name, addon_path, config_dir, repo_root)
        if conflict:
            return conflict
    return _profile_refusal(name, manifest, profile.addon_pki_required)


def _existing(config_dir: Path, module: str) -> list[ServiceRequest]:
    """A request for each service directory the PKI already has for `module`: what to hold
    when the request itself cannot be read."""
    root = pki_dir(config_dir) / module
    if module in RESERVED_MODULES or not root.is_dir():
        return []
    return [
        ServiceRequest(module, path.name, None)
        for path in sorted(root.iterdir())
        if path.is_dir() and _LABEL_RE.match(path.name)
    ]


def _held(
    block: object, name: str, why: str, config_dir: Path, keep: bool
) -> list[ServiceRequest]:
    """The requests of an add-on's block, every one held back for `why`: read as the block
    states them, without the names rule; the directories the PKI has for the add-on where the
    block itself is malformed."""
    try:
        found = parse_request(block, name, f"{name}/papaia-app.yaml", addon=True, judge_names=False)
    except PkiError:
        found = _existing(config_dir, name)
    return [replace(request, hold=why, keep=keep) for request in found]


def _addon_requests(
    entry: dict, config_dir: Path, repo_root: Path, root_env: dict
) -> list[ServiceRequest]:
    """The requests of one active add-on. Whatever is wrong with them stays this add-on's
    own: its requests are held back (`ServiceRequest.hold`), so the core's and every other
    add-on's issuance goes on. Only the strict profile stops the run: for an add-on without
    a request and for a name the core itself holds."""
    name = str(entry.get("name") or "")
    path = deployment.resolve_addon_path(entry, repo_root)
    manifest, reason = _manifest(path)
    if manifest is None:
        # Nothing says what it asks for: what it has stays as it is.
        return [
            replace(request, hold=f"add-on '{name}': {reason}", keep=True)
            for request in _existing(config_dir, name)
        ]
    try:
        strict = security_profile.load(root_env).addon_pki_required
    except security_profile.ProfileError as exc:
        raise PkiError(str(exc)) from exc
    refusal = _profile_refusal(name, manifest, strict)
    if refusal:
        raise PkiError(refusal)
    block = manifest.get("pki")
    try:
        return parse_request(
            block, name, f"{name}/papaia-app.yaml", addon=True,
            **request_context(
                name, path, config_dir, repo_root, by_precedence=True, root_env=root_env
            ),
        )
    except ComposeUnknown as exc:
        # The names cannot be judged: what the add-on has stays where it is, nothing is
        # issued or renewed for it, and the run says so.
        return _held(block, name, str(exc), config_dir, True)
    except PkiError as exc:
        if strict and _requested_names(block) & core_names(repo_root):
            raise  # the strict profile stops on a name of the core
        # A name another server holds, one the compose file lacks, a malformed block: this
        # add-on only. Its certificates are neither issued nor renewed and are put aside.
        return _held(block, name, str(exc), config_dir, False)


def collect(
    config_dir: Path, repo_root: Path, profiles: set[str] | None = None
) -> list[ServiceRequest]:
    """Everything requested by the core modules that are on (or those of `profiles`) and by
    the active add-ons."""
    from . import core_journal  # it imports modules that import this one

    root = common.parse_env_file(config_dir / ".env")
    requests = core_requests(
        repo_root, common.cluster_profiles(root) if profiles is None else profiles
    )
    # A module with its erasure journal runs as the configuration owner, not as its
    # image's user (lib/core_journal.py): its keys follow.
    for index, request in enumerate(requests):
        user = core_journal.service_user(config_dir, request.name)
        if user is not None:
            requests[index] = replace(request, uid=user)
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        requests += _addon_requests(entry, config_dir, repo_root, root)
    return requests


# ─────────────────────────────────────────────────────────────────────────
# openssl
# ─────────────────────────────────────────────────────────────────────────


def _openssl(args: list[str], stdin: str | None = None) -> str:
    try:
        done = subprocess.run(
            ["openssl", *args], input=stdin, capture_output=True, text=True, timeout=60,
            check=False,
        )  # fmt: skip
    except FileNotFoundError as exc:
        raise PkiError("openssl not found; it is needed for the platform PKI") from exc
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip().splitlines()
        raise PkiError(f"openssl {args[0]} failed: {detail[-1] if detail else done.returncode}")
    return done.stdout


def _new_key(path: Path) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    _openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
              "-out", str(tmp)])  # fmt: skip
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _not_after(pem: str) -> datetime:
    line = _openssl(["x509", "-noout", "-enddate"], stdin=pem).strip()
    value = " ".join(line.partition("=")[2].split())
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _fingerprint(pem: str) -> str:
    out = _openssl(["x509", "-noout", "-fingerprint", "-sha256"], stdin=pem)
    return out.strip().partition("=")[2].replace(":", "").lower()


def _subject(pem: str) -> str:
    return _openssl(["x509", "-noout", "-subject"], stdin=pem).strip().partition("=")[2].strip()


def _not_before(pem: str) -> datetime:
    line = _openssl(["x509", "-noout", "-startdate"], stdin=pem).strip()
    value = " ".join(line.partition("=")[2].split())
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _self_signed(pem: str) -> bool:
    names = _openssl(["x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"], stdin=pem)
    lines = [line.partition("=")[2].strip() for line in names.splitlines() if line.strip()]
    return len(lines) == 2 and lines[0] == lines[1]


def _pems(text: str) -> list[str]:
    """The PEM certificates in `text`, each with clean lines and a final newline."""
    return [
        "\n".join(line.strip() for line in m.group(0).splitlines() if line.strip()) + "\n"
        for m in _PEM_RE.finditer(text)
    ]


def _public_key(path: Path | None = None, pem: str | None = None) -> str:
    """The public key of a private key file, or of a certificate given as `pem`."""
    if pem is not None:
        return _openssl(["x509", "-noout", "-pubkey"], stdin=pem).strip()
    return _openssl(["pkey", "-pubout", "-passin", "pass:", "-in", str(path)]).strip()


def _serial() -> str:
    # Random and positive: 159 bits, as RFC 5280 asks for at most 20 octets.
    return "0x" + format(secrets.randbits(159) | 1 << 158, "x")


def _sign(ca: Path, csr: Path, ext: str, out: Path, days: int) -> None:
    extfile = out.with_name(out.name + ".ext")
    extfile.write_text(ext, encoding="utf-8")
    try:
        _openssl(["x509", "-req", "-in", str(csr), "-CA", str(ca / "ca.crt"),
                  "-CAkey", str(ca / "ca.key"), "-set_serial", _serial(), "-days", str(days),
                  "-sha256", "-extfile", str(extfile), "-out", str(out)])  # fmt: skip
    finally:
        extfile.unlink(missing_ok=True)


# ─────────────────────────────────────────────────────────────────────────
# the CA
# ─────────────────────────────────────────────────────────────────────────


def _ca_files(ca: Path, slot: str) -> tuple[Path, Path, Path]:
    """Key, certificate and chain of the active CA (slot `ca`) or of the staged one
    (`next`)."""
    if slot == "ca":
        return ca / "ca.key", ca / "ca.crt", ca / "chain.crt"
    return ca / "next.key", ca / "next.crt", ca / "next-chain.crt"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def _anchors(cert: str, chain: str) -> list[str]:
    """What a peer must trust to accept the leaves of a CA: the CA itself when it is
    self-signed, else the root of its chain."""
    if _self_signed(cert):
        return [cert if cert.endswith("\n") else cert + "\n"]
    return [pem for pem in _pems(chain) if _self_signed(pem)]


def _intermediates(cert: str, chain: str) -> str:
    """What follows every leaf of a CA: nothing for a self-signed CA, else the CA and the
    intermediates of its chain up to (not including) the root."""
    if not cert or _self_signed(cert):
        return ""
    return "".join([*_pems(cert), *(pem for pem in _pems(chain) if not _self_signed(pem))])


def _staged(ca: Path) -> dict | None:
    """The record of the staged CA (`staged_at`, `source`), or None. `next.json` is written
    last, so a staging cut off halfway counts as none."""
    key, cert, _ = _ca_files(ca, "next")
    if not (key.is_file() and cert.is_file()):
        return None
    try:
        data = json.loads((ca / "next.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("staged_at"), str) else None


def _source(ca: Path) -> str:
    """`pki` for the CA papaia-ctl made, `company` for one imported with `rotate-ca`."""
    try:
        data = json.loads((ca / "active.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "pki"
    return str(data.get("source") or "pki") if isinstance(data, dict) else "pki"


def _create_ca(ca: Path, slot: str = "ca") -> None:
    """A new CA key and certificate, active (slot `ca`) or staged (`next`). Both are made
    as temporaries next to the live files and moved into place only once both exist, the
    key first; a failure leaves the old pair as it was."""
    common.ensure_dir(ca)
    os.chmod(ca, 0o700)
    live_key, live_cert, live_chain = _ca_files(ca, slot)
    key, cert = live_key.with_name(live_key.name + ".new"), live_cert.with_name(
        live_cert.name + ".new"
    )
    try:
        _new_key(key)
        _openssl(["req", "-new", "-x509", "-key", str(key), "-out", str(cert),
                  "-days", str(CA_DAYS), "-sha256", "-subj", "/CN=papaia-platform-ca/O=papAIa",
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign"])  # fmt: skip
        os.replace(key, live_key)
        os.replace(cert, live_cert)
        live_chain.unlink(missing_ok=True)
        if slot == "ca":
            (ca / "active.json").unlink(missing_ok=True)
    finally:
        for leftover in (key, cert, key.with_name(key.name + ".tmp")):
            leftover.unlink(missing_ok=True)


def _stage(ca: Path, now: datetime, imported: CaImport | None) -> None:
    """A new CA next to the active one: made here, or the imported one. A CA staged before
    is replaced as a whole; `next.json` comes last."""
    (ca / "next.json").unlink(missing_ok=True)
    key, cert, chain = _ca_files(ca, "next")
    if imported is None:
        _create_ca(ca, "next")
    else:
        common.ensure_dir(ca)
        os.chmod(ca, 0o700)
        tmp = key.with_name(key.name + ".new")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(imported.key)
        os.replace(tmp, key)
        common.atomic_write(cert, imported.cert)
        if imported.chain:
            common.atomic_write(chain, imported.chain)
        else:
            chain.unlink(missing_ok=True)
    record = {"staged_at": _iso(now), "source": "company" if imported else "pki"}
    common.atomic_write(ca / "next.json", json.dumps(record, indent=2) + "\n")


def _drop_staged(ca: Path) -> None:
    (ca / "next.json").unlink(missing_ok=True)
    for path in _ca_files(ca, "next"):
        path.unlink(missing_ok=True)


def _activate(ca: Path, now: datetime) -> None:
    """The staged CA becomes the active one. The anchors of the one it replaces are retired
    first, so they stay in the bundles until its last leaf has ended; then key,
    certificate and chain move over, the key first. A run cut off between key and
    certificate finds a key that matches the staged certificate and finishes the move."""
    staged = _staged(ca)
    assert staged is not None
    old_cert, old_chain = _read(ca / "ca.crt"), _read(ca / "chain.crt")
    if old_cert:
        _retire(ca, "".join(_anchors(old_cert, old_chain)), now)
    for source, target, private in zip(_ca_files(ca, "next"), _ca_files(ca, "ca"),
                                       (True, False, False), strict=True):  # fmt: skip
        if not source.is_file():
            target.unlink(missing_ok=True)
            continue
        tmp = target.with_name(target.name + ".new")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(source.read_text(encoding="utf-8"))
        os.replace(tmp, target)
    record = {"source": staged.get("source", "pki"), "activated_at": _iso(now)}
    common.atomic_write(ca / "active.json", json.dumps(record, indent=2) + "\n")
    _drop_staged(ca)


def _ca_end(cert: str, chain: str) -> datetime:
    """The end of the CA's own certificate or of the first one of its chain to end."""
    return min(_not_after(pem) for pem in [cert, *_pems(chain)])


def _ca_pair_matches(ca: Path, cert: Path | None = None) -> bool:
    """Whether ca.key is the key of ca.crt, or of `cert` (a rotation cut off between the
    two moves, or a file replaced by hand, leaves a pair that cannot sign)."""
    try:
        key = _public_key(ca / "ca.key")
        pem = _public_key(pem=_read(cert or ca / "ca.crt"))
    except PkiError:
        return False
    return key == pem


def _retire(ca: Path, pem: str, now: datetime) -> None:
    """Keeps `pem` in the bundles until the last leaf it signed has ended."""
    drop = (now + timedelta(days=LEAF_DAYS)).strftime(_TIME)
    retired = [*_retired(ca), {"pem": pem, "drop_after": drop}]
    common.atomic_write(ca / "retired.json", json.dumps(retired, indent=2) + "\n")


def _retired(ca: Path) -> list[dict]:
    path = ca / "retired.json"
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [e for e in data if isinstance(e, dict) and "pem" in e and "drop_after" in e]


def _bundle_pems(ca: Path, now: datetime) -> list[tuple[str, str]]:
    """(pem, role) of the CAs the services trust: the active one, a staged one, then the
    retired ones whose last leaf may still be in use. Each anchor once."""
    found: list[tuple[str, str]] = []

    def add(pems: list[str], role: str) -> None:
        for pem in pems:
            if all(pem.strip() != have.strip() for have, _ in found):
                found.append((pem, role))

    add(_anchors(_read(ca / "ca.crt"), _read(ca / "chain.crt")), "active")
    if _staged(ca) is not None:
        add(_anchors(_read(ca / "next.crt"), _read(ca / "next-chain.crt")), "staged")
    for entry in _retired(ca):
        if datetime.strptime(entry["drop_after"], _TIME).replace(tzinfo=timezone.utc) > now:
            pems = _pems(entry["pem"])
            add(pems if len(pems) > 1 else [entry["pem"]], "retired")
    return found


# ─────────────────────────────────────────────────────────────────────────
# issuing
# ─────────────────────────────────────────────────────────────────────────


class _Audit:
    """Opens the audit outbox at the first write, so a run without a change leaves no
    trace; the outbox is checked (AuditLog's pre-flight) before that write is made."""

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.log: realm_sync.AuditLog | None = None

    def before(self) -> None:
        if self.log is None:
            self.log = realm_sync.AuditLog(
                realm_sync.audit_path(self.config_dir),
                realm_sync.new_correlation_id(),
                writer="papaia-ctl/pki",
            )

    def row(self, kind: str, name: str, action: str, operation: str,
            detail: dict | None = None) -> None:  # fmt: skip
        """One papaia.audit/1 row: `name` is an identifier (object_ref id), never a
        subject or a sentence; a count goes into `detail`."""
        self.before()
        assert self.log is not None
        change = realm_sync.Change(kind, name, action, operation)
        self.log.write(change, "allowed", host=True, detail=detail)

    def close(self) -> None:
        if self.log is not None:
            self.log.close()


def _leaf_due(directory: Path, request: ServiceRequest, now: datetime) -> bool:
    for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
        cert = directory / f"{kind}.crt"
        if not wanted:
            continue
        if not cert.is_file() or not (directory / f"{kind}.key").is_file():
            return True
        try:
            pem = cert.read_text(encoding="utf-8")
            end = _not_after(pem)
            lifetime = end - _not_before(pem)
        except (PkiError, ValueError):
            return True
        # Two thirds of the leaf's own lifetime have passed (day 60 of 90).
        if end - now < lifetime / 3:
            return True
    return False


def _stamp(request: ServiceRequest, issuer: str) -> dict:
    return {
        "format": FORMAT,
        "module": request.module,
        "name": request.name,
        "uid": request.uid,
        "dns": list(request.dns),
        "client": request.client,
        "issuer": issuer,
    }


# A service directory handed to another account: that account's, and passable (not
# listable) for others, so the operator's next run can still read the public files in it.
HANDED_MODE = 0o711
_SERVICE_FILES = (
    "ca.crt", "tls.crt", "tls.key", "client.crt", "client.key", "generation", "request.json",
)  # fmt: skip
ROOT_COMMAND = "sudo tools/papaia-ctl pki renew"


def _euid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None


def _uid_of(path: Path) -> int:
    """The owner of `path` itself; a symbolic link is never followed."""
    return os.lstat(path).st_uid


def _owner(path: Path, uid: int | None) -> None:
    if uid is not None and _euid() == 0:
        os.chown(path, uid, -1)


def _locked_out(directory: Path) -> bool:
    """Whether `directory` is there and belongs to another account than this run, which is
    not root: nothing can be written in it."""
    euid = _euid()
    if euid in (None, 0):
        return False
    try:
        return _uid_of(directory) != euid
    except FileNotFoundError:
        return False


def _needs_root(request: ServiceRequest, directory: Path) -> str:
    return (
        f"{request.label}: {directory} belongs to another account and only root can write "
        f"there; run '{ROOT_COMMAND}' once"
    )


def _chown_fd(path: Path, fd: int, uid: int) -> None:
    """`os.fchown` of the open `path`."""
    os.fchown(fd, uid, -1)


def _open_folder(directory: Path) -> int:
    """A descriptor of a service directory. Neither it nor its module folder is followed
    when it is a symbolic link."""
    try:
        parent = os.open(directory.parent, config_owner.DIR_FLAGS)
        try:
            return os.open(directory.name, config_owner.DIR_FLAGS, dir_fd=parent)
        finally:
            os.close(parent)
    except OSError as exc:
        raise PkiError(
            f"{directory} is not a folder (a symbolic link is never followed); "
            "remove it and run again"
        ) from exc


def _hand_over_file(folder: int, path: Path, uid: int) -> bool:
    """One file of the open service directory `folder` to `uid`; False when it is not there
    or is `uid`'s already."""
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise PkiError(f"{path} is not a regular file; remove it and run again") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PkiError(f"{path} is not a regular file; remove it and run again")
        if _uid_of(path) == uid:
            return False
        _chown_fd(path, fd, uid)
        return True
    finally:
        os.close(fd)


def _hand_over(directory: Path, request: ServiceRequest) -> bool:
    """Run as root: the files of one service to its user (without `uid`: to the owner of the
    configuration directory), whether or not this run issued them. Only regular files with
    one name are touched and a link is never followed. True when something changed."""
    if _euid() != 0:
        return False
    owner = _uid_of(directory.parents[2])  # <config>/pki/<module>/<service>
    uid = owner if request.uid is None else request.uid
    mode = 0o700 if uid == owner else HANDED_MODE
    changed = False
    folder = _open_folder(directory)
    try:
        for name in _SERVICE_FILES:
            changed = _hand_over_file(folder, directory / name, uid) or changed
        if _uid_of(directory) != uid:
            _chown_fd(directory, folder, uid)
            changed = True
        if stat.S_IMODE(os.fstat(folder).st_mode) != mode:
            os.fchmod(folder, mode)
            changed = True
    finally:
        os.close(folder)
    return changed


def _issue_leaf(ca: Path, directory: Path, request: ServiceRequest, kind: str, days: int,
                chain: str) -> None:  # fmt: skip
    """One key and certificate (`tls` for the server, `client`) into `directory`, valid for
    `days`; `chain` (the intermediates of a company CA) follows the leaf."""
    key, cert = directory / f"{kind}.key", directory / f"{kind}.crt"
    new_key, csr, new_cert = (directory / f".{kind}.{s}" for s in ("key", "csr", "crt"))
    common_ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    if kind == "tls":
        san = ",".join(f"DNS:{name}" for name in request.dns)
        ext = f"{common_ext}extendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
    else:
        ext = f"{common_ext}extendedKeyUsage=clientAuth\n"
    try:
        _new_key(new_key)
        _openssl(["req", "-new", "-key", str(new_key), "-out", str(csr),
                  "-subj", f"/CN={request.name}/O=papAIa"])  # fmt: skip
        _sign(ca, csr, ext, new_cert, days)
        if chain:
            with new_cert.open("a", encoding="utf-8") as handle:
                handle.write(chain)
        for path in (new_key, new_cert):
            _owner(path, request.uid)
        os.chmod(new_cert, 0o644)
        # The key first: a reader never pairs a new certificate with the old key.
        os.replace(new_key, key)
        os.replace(new_cert, cert)
    finally:
        for path in (new_key, csr, new_cert):
            path.unlink(missing_ok=True)


def _write_service(ca: Path, root: Path, request: ServiceRequest, bundle: str, issuer: str,
                   *, certificates: bool, days: int = LEAF_DAYS, chain: str = "",
                   stamp: dict | None = None) -> None:  # fmt: skip
    directory = root / request.module / request.name
    common.ensure_dir(directory)
    os.chmod(directory, 0o700)
    _owner(directory, request.uid)
    if certificates:
        for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
            if wanted:
                _issue_leaf(ca, directory, request, kind, days, chain)
            else:
                (directory / f"{kind}.key").unlink(missing_ok=True)
                (directory / f"{kind}.crt").unlink(missing_ok=True)
    common.atomic_write(directory / "ca.crt", bundle)
    common.atomic_write(
        directory / "request.json",
        json.dumps(stamp or _stamp(request, issuer), indent=2) + "\n",
    )
    generation = directory / "generation"
    current = generation.read_text(encoding="ascii").strip() if generation.is_file() else "0"
    # Last: a reader that sees a new generation sees the complete set.
    common.atomic_write(generation, f"{int(current) + 1 if current.isdigit() else 1}\n")
    for name in ("ca.crt", "request.json", "generation"):
        _owner(directory / name, request.uid)
    _hand_over(directory, request)


def issue(
    config_dir: Path,
    requests: list[ServiceRequest],
    *,
    now: datetime | None = None,
    force: bool = False,
    rotate_ca: bool = False,
    import_ca: CaImport | None = None,
) -> Result:
    """Brings the files of the PKI in line with `requests`. `force` renews every leaf.
    `rotate_ca` takes the next step of a new CA: it stages one, or makes the staged one
    active; `import_ca` stages a CA of the company PKI. With PAPAIA_PKI_MODE=external the
    operator's certificates are checked and installed instead."""
    root_env = common.parse_env_file(config_dir / ".env")
    held = [r for r in requests if r.hold]
    requests = [r for r in requests if not r.hold]
    with _locked(config_dir):
        when = now or datetime.now(timezone.utc)
        if mode(root_env) == "external":
            if rotate_ca or import_ca is not None:
                raise PkiError(
                    f"{MODE_KEY}=external: papaia-ctl issues no certificates and keeps no CA "
                    "to rotate; replace the certificates below "
                    f"{pki_dir(config_dir) / EXTERNAL_DIR} instead"
                )
            return _install_external(config_dir, requests, when, held)
        return _issue(config_dir, requests, when, force, rotate_ca, import_ca, held)


def _ca_step(ca: Path, now: datetime, rotate_ca: bool, import_ca: CaImport | None,
             audit: _Audit, result: Result) -> None:  # fmt: skip
    """Makes, repairs, stages or activates the CA as this run asks for."""
    name = "papaia-platform-ca"
    if not (ca / "ca.key").is_file() or not (ca / "ca.crt").is_file():
        audit.before()
        _create_ca(ca)
        audit.row("ca", name, "created", "ca_create")
        result.ca = "created"
    elif not _ca_pair_matches(ca):
        if _staged(ca) is not None and _ca_pair_matches(ca, ca / "next.crt"):
            # An activation cut off between the key and the certificate: finish it.
            audit.before()
            _activate(ca, now)
            audit.row("ca", name, "activated", "ca_activate")
            result.ca = "activated"
        else:
            current = (ca / "ca.crt").read_text(encoding="utf-8")
            audit.before()
            _create_ca(ca)
            _retire(ca, current, now)
            audit.row("ca", name, "recreated", "ca_repair")
            result.ca = "recreated"
            result.warnings.append(
                "the CA key did not match the CA certificate; a new CA was created and "
                "every certificate issued again"
            )
    staged = _staged(ca)
    if staged is not None and _read(ca / "next.crt").strip() == _read(ca / "ca.crt").strip():
        _drop_staged(ca)  # an activation that ended before its clean-up
        staged = None
    if import_ca is not None:
        audit.before()
        _stage(ca, now, import_ca)
        audit.row("ca", f"sha256:{_fingerprint(import_ca.cert)}", "staged", "ca_import")
        result.ca = "staged"
        return
    if staged is not None:
        since = now - datetime.strptime(staged["staged_at"], _TIME).replace(tzinfo=timezone.utc)
        if rotate_ca or since >= timedelta(days=STAGE_DAYS):
            audit.before()
            _activate(ca, now)
            audit.row("ca", name, "activated", "ca_activate")
            result.ca = "activated"
        return
    current = _read(ca / "ca.crt")
    left = _ca_end(current, _read(ca / "chain.crt")) - now
    if rotate_ca or (left < timedelta(days=CA_RENEW_LEFT_DAYS) and _source(ca) == "pki"):
        audit.before()
        _stage(ca, now, None)
        audit.row("ca", name, "staged", "ca_stage")
        result.ca = "staged"
    elif left < timedelta(days=CA_RENEW_LEFT_DAYS):
        result.warnings.append(
            f"the company CA {_subject(current)} ends on {_iso(now + left)[:10]}; stage its "
            "successor with 'papaia-ctl pki rotate-ca --cert=... --key=... --chain=...'"
        )


def _issue(
    config_dir: Path,
    requests: list[ServiceRequest],
    now: datetime,
    force: bool,
    rotate_ca: bool,
    import_ca: CaImport | None = None,
    held: list[ServiceRequest] = (),  # type: ignore[assignment]
) -> Result:
    root, result, audit = pki_dir(config_dir), Result(), _Audit(config_dir)
    ca = root / "ca"
    try:
        common.ensure_dir(root)
        if rotate_ca or import_ca is not None:
            # A new CA goes into every service directory: one that cannot be written
            # would be left trusting the old one only.
            for request in requests:
                directory = root / request.module / request.name
                if _locked_out(directory):
                    raise PkiError(_needs_root(request, directory))
        _ca_step(ca, now, rotate_ca, import_ca, audit, result)
        pems = _bundle_pems(ca, now)
        bundle = "".join(pem if pem.endswith("\n") else pem + "\n" for pem, _ in pems)
        active = (ca / "ca.crt").read_text(encoding="utf-8")
        chain = _read(ca / "chain.crt")
        issuer = hashlib.sha256(active.encode("utf-8")).hexdigest()
        # A leaf never outlives its CA: in the CA's last days it ends with it.
        days = min(LEAF_DAYS, int((_ca_end(active, chain) - now).total_seconds() // 86400))
        if days < 1:
            raise PkiError(
                f"the platform CA {_subject(active)} ends within a day; make a new one "
                "active with 'papaia-ctl pki rotate-ca'"
            )
        leaf_chain = _intermediates(active, chain)
        if not (root / "ca-bundle.crt").is_file() or (root / "ca-bundle.crt").read_text(
            encoding="utf-8"
        ) != bundle:
            common.atomic_write(root / "ca-bundle.crt", bundle)

        for request in requests:
            directory = root / request.module / request.name
            locked = _locked_out(directory)
            try:
                stamp = _read_stamp(directory)
            except PermissionError:
                # Handed over with mode 0700: not even the public files can be read.
                result.warnings.append(_needs_root(request, directory))
                continue
            if stamp is None:
                action = "issued"
            elif force or stamp != _stamp(request, issuer) or _leaf_due(directory, request, now):
                action = "renewed"
            elif (directory / "ca.crt").read_text(encoding="utf-8") != bundle:
                action = "bundle"
            else:
                if _hand_over(directory, request):
                    audit.row("certificate", request.label, "handed_over", "hand_over")
                    result.handed_over.append(request.label)
                continue
            if locked:
                # Files that are all there keep serving; missing ones stop the run.
                if _missing(directory, request):
                    raise PkiError(_needs_root(request, directory))
                result.warnings.append(_needs_root(request, directory))
                continue
            if action == "bundle":
                _write_service(ca, root, request, bundle, issuer, certificates=False)
                result.bundle_updated.append(request.label)
                continue
            audit.before()
            _write_service(ca, root, request, bundle, issuer, certificates=True, days=days,
                           chain=leaf_chain)  # fmt: skip
            operation = "issue" if action == "issued" else "renew"
            audit.row("certificate", request.label, action, operation)
            (result.issued if action == "issued" else result.renewed).append(request.label)
            _warn_owner(request, result)

        _note_held(held, result)
        _set_aside(root, held, audit, result)
        _clear_held(root, requests, audit)
        _remove_unrequested(root, [*requests, *held], audit, result)
        _write_inventory(root, requests, pems, _source(ca), held)
        _write_trust_bundle(config_dir, bundle)
    finally:
        audit.close()
    return result


def _read_stamp(directory: Path) -> dict | None:
    """`request.json` of a service directory, None before its first certificate."""
    path = directory / "request.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _missing(directory: Path, request: ServiceRequest) -> bool:
    """Whether a file the request needs is not there."""
    names = ["ca.crt"]
    for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
        if wanted:
            names += [f"{kind}.crt", f"{kind}.key"]
    return not all((directory / name).is_file() for name in names)


def _warn_owner(request: ServiceRequest, result: Result) -> None:
    if (
        request.uid is not None
        and platform.system() == "Linux"
        and hasattr(os, "geteuid")
        and os.geteuid() not in (0, request.uid)
    ):
        result.warnings.append(
            f"{request.label}: the files belong to uid {os.geteuid()}, the service "
            f"runs as uid {request.uid}; run 'papaia-ctl pki renew' as root"
        )


def _issued_dirs(root: Path):
    """(module directory, service directory) of everything the PKI wrote for a service."""
    if not root.is_dir():
        return
    for module_dir in sorted(
        p for p in root.iterdir() if p.is_dir() and p.name not in ("ca", EDGE_DIR, EXTERNAL_DIR)
    ):
        for directory in sorted(p for p in module_dir.iterdir() if p.is_dir()):
            try:
                issued = (directory / "request.json").is_file()
            except PermissionError:
                issued = True  # handed to a service user
            if issued:
                yield module_dir, directory


HELD_SUFFIX = ".held"


def _note_held(held: list[ServiceRequest], result: Result) -> None:
    """A warning for each request that is held back."""
    for request in held:
        left = "; what it has stays as it is" if request.keep else ""
        result.warnings.append(f"{request.label}: not issued: {request.hold}{left}")


def _set_aside(root: Path, held: list[ServiceRequest], audit: _Audit, result: Result) -> None:
    """Put the certificate and key of each held request aside, in their directory, under
    names the service does not read (`tls.key.held`): a name conflict must not leave a valid
    certificate for the name in use. Owner and mode stay; a later run does the same again
    without effect; the CA's files are never touched. A running service keeps the key it
    loaded until it restarts. A request held with `keep` (its names cannot be judged) is
    left as it is."""
    for request in held:
        if request.keep:
            continue
        directory = root / request.module / request.name
        moved = False
        try:
            for kind in ("tls", "client"):
                for suffix in ("key", "crt"):
                    source = directory / f"{kind}.{suffix}"
                    if source.is_file():
                        if not moved:
                            audit.before()
                        os.replace(source, directory / f"{kind}.{suffix}{HELD_SUFFIX}")
                        moved = True
        except PermissionError:
            result.warnings.append(
                f"{request.label}: held back, but {directory} belongs to another account; run "
                f"'{ROOT_COMMAND}' to set its certificate aside"
            )
            continue
        if moved:
            audit.row("certificate", request.label, "held", "hold")


def _clear_held(root: Path, requests: list[ServiceRequest], audit: _Audit) -> None:
    """Remove what `_set_aside` left for a request that is issued again."""
    for request in requests:
        directory = root / request.module / request.name
        try:
            found = sorted(directory.glob(f"*{HELD_SUFFIX}")) if directory.is_dir() else []
            for path in found:
                audit.before()
                path.unlink(missing_ok=True)
        except PermissionError:
            continue


def _remove_unrequested(root: Path, requests: list[ServiceRequest], audit: _Audit,
                        result: Result) -> None:  # fmt: skip
    wanted = {(r.module, r.name) for r in requests}
    for module_dir, directory in list(_issued_dirs(root)):
        if (module_dir.name, directory.name) in wanted:
            continue
        if _locked_out(directory):
            result.warnings.append(
                f"{module_dir.name}/{directory.name}: no longer requested, but {directory} "
                f"belongs to another account; run '{ROOT_COMMAND}' to remove it"
            )
            continue
        audit.before()
        shutil.rmtree(directory)
        label = f"{module_dir.name}/{directory.name}"
        audit.row("certificate", label, "removed", "remove")
        result.removed.append(label)
        if not any(module_dir.iterdir()):
            module_dir.rmdir()


# ─────────────────────────────────────────────────────────────────────────
# a CA of the company PKI
# ─────────────────────────────────────────────────────────────────────────


def _key_size(pem: str) -> tuple[str, int]:
    """(algorithm, bits) of a certificate's public key."""
    text = _openssl(["x509", "-noout", "-text"], stdin=pem)
    algorithm = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    bits = re.search(r"Public-Key:\s*\((\d+) bit", text)
    return (algorithm.group(1) if algorithm else "", int(bits.group(1)) if bits else 0)


def _read_input(path: Path, what: str) -> str:
    try:
        if path.stat().st_size > MAX_BUNDLE_BYTES:
            raise PkiError(f"{what} {path}: larger than {MAX_BUNDLE_BYTES // 1024} KiB")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or "not a text file"
        raise PkiError(f"{what} {path}: cannot be read ({reason})") from None


def check_import(cert_path: Path, key_path: Path, chain_path: Path | None,
                 now: datetime | None = None) -> CaImport:  # fmt: skip
    """A CA of the company PKI that can issue the leaves: one CA certificate (CA:TRUE,
    keyCertSign) that matches the key, is valid now and outlives the leaf lifetime; an
    RSA key of at least MIN_RSA_BITS or an EC key. A CA that is not self-signed needs its
    chain up to the root, which must verify. PkiError naming the first problem."""
    now = now or datetime.now(timezone.utc)
    text = _read_input(cert_path, "--cert")
    if "PRIVATE KEY" in text:
        raise PkiError(f"--cert {cert_path}: contains a private key; give it with --key")
    pems = _pems(text)
    if len(pems) != 1:
        raise PkiError(f"--cert {cert_path}: must hold exactly one certificate in PEM form")
    cert = pems[0]
    try:
        name = _subject(cert)
    except PkiError:
        raise PkiError(f"--cert {cert_path}: the certificate is not readable") from None
    if not _is_ca(cert):
        raise PkiError(f"--cert {cert_path}: {name} is not a CA certificate (CA:TRUE)")
    usage = _openssl(["x509", "-noout", "-ext", "keyUsage"], stdin=cert)
    if "Certificate Sign" not in usage:
        raise PkiError(f"--cert {cert_path}: {name} may not sign certificates (keyCertSign)")
    if _not_before(cert) > now:
        raise PkiError(f"--cert {cert_path}: {name} is not valid yet")
    if _not_after(cert) - now < timedelta(days=LEAF_DAYS + 1):
        raise PkiError(
            f"--cert {cert_path}: {name} ends within {LEAF_DAYS + 1} days; a CA must outlive "
            "the leaves it issues"
        )
    algorithm, bits = _key_size(cert)
    if algorithm == "rsaEncryption" and bits < MIN_RSA_BITS:
        raise PkiError(f"--cert {cert_path}: an RSA key needs at least {MIN_RSA_BITS} bits")
    if algorithm not in ("rsaEncryption", "id-ecPublicKey"):
        raise PkiError(f"--cert {cert_path}: the key must be RSA or EC, not {algorithm}")
    key = _read_input(key_path, "--key")
    try:
        matches = _public_key(key_path) == _public_key(pem=cert)
    except PkiError:
        raise PkiError(
            f"--key {key_path}: cannot be read (a key with a passphrase is not supported)"
        ) from None
    if not matches:
        raise PkiError(f"--key {key_path}: is not the key of {name}")
    if _self_signed(cert):
        if chain_path is not None:
            raise PkiError("--chain: only for a CA that is not self-signed")
        return CaImport(cert, key)
    if chain_path is None:
        raise PkiError(
            f"--cert {cert_path}: {name} is not self-signed; give its issuers up to the root "
            "with --chain"
        )
    chain_text = _read_input(chain_path, "--chain")
    if "PRIVATE KEY" in chain_text:
        raise PkiError(f"--chain {chain_path}: contains a private key")
    chain = _pems(chain_text)
    roots = [pem for pem in chain if _self_signed(pem)]
    if not chain or not roots:
        raise PkiError(f"--chain {chain_path}: holds no root certificate (self-signed)")
    for pem in chain:
        if not _is_ca(pem):
            raise PkiError(f"--chain {chain_path}: {_subject(pem)} is not a CA certificate")
    workdir = Path(tempfile.mkdtemp(prefix="papaia-pki-"))
    try:
        (workdir / "roots.pem").write_text("".join(roots), encoding="utf-8")
        (workdir / "chain.pem").write_text("".join(chain), encoding="utf-8")
        (workdir / "ca.pem").write_text(cert, encoding="utf-8")
        try:
            _openssl(["verify", "-CAfile", str(workdir / "roots.pem"), "-untrusted",
                      str(workdir / "chain.pem"), str(workdir / "ca.pem")])  # fmt: skip
        except PkiError as exc:
            raise PkiError(
                f"--chain {chain_path}: does not lead {name} to a root ({exc})"
            ) from None
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return CaImport(cert, key, "".join(chain))


# ─────────────────────────────────────────────────────────────────────────
# external mode
# ─────────────────────────────────────────────────────────────────────────


def _rfc2253(pem: str, what: str) -> str:
    return _openssl(["x509", "-noout", what, "-nameopt", "RFC2253"], stdin=pem).partition("=")[
        2
    ].strip()


def _dns_names(pem: str) -> set[str]:
    try:
        text = _openssl(["x509", "-noout", "-ext", "subjectAltName"], stdin=pem)
    except PkiError:
        return set()
    return {
        part.strip()[4:]
        for line in text.splitlines()
        for part in line.split(",")
        if part.strip().startswith("DNS:")
    }


def _check_external_leaf(source: Path, request: ServiceRequest, kind: str, bundle_file: Path | None,
                         now: datetime) -> list[str]:  # fmt: skip
    label = f"{EXTERNAL_DIR}/{request.label}/{kind}.crt"
    cert_path, key_path = source / f"{kind}.crt", source / f"{kind}.key"
    missing = [p.name for p in (cert_path, key_path) if not p.is_file()]
    if missing:
        return [f"{EXTERNAL_DIR}/{request.label}: {' and '.join(missing)} missing"]
    pems = _pems(_read(cert_path))
    if not pems:
        return [f"{label}: no certificate in PEM form"]
    leaf, problems = pems[0], []
    try:
        if _not_after(leaf) <= now:
            problems.append(f"{label}: has expired")
    except PkiError:
        return [f"{label}: the certificate is not readable"]
    try:
        if _public_key(key_path) != _public_key(pem=leaf):
            problems.append(f"{label}: does not match {kind}.key")
    except PkiError:
        problems.append(f"{EXTERNAL_DIR}/{request.label}/{kind}.key: cannot be read "
                        "(a key with a passphrase is not supported)")  # fmt: skip
    if kind == "tls":
        lacking = [name for name in request.dns if name not in _dns_names(leaf)]
        if lacking:
            problems.append(f"{label}: subjectAltName lacks {', '.join(lacking)}")
    else:
        names = [part for part in _rfc2253(leaf, "-subject").split(",") if part.startswith("CN=")]
        if names != [f"CN={request.name}"]:
            problems.append(f"{label}: its subject must be CN={request.name}")
    if bundle_file is not None:
        purpose = "sslserver" if kind == "tls" else "sslclient"
        try:
            _openssl(["verify", "-purpose", purpose, "-CAfile", str(bundle_file), "-untrusted",
                      str(cert_path), str(cert_path)])  # fmt: skip
        except PkiError as exc:
            usage = "serverAuth" if kind == "tls" else "clientAuth"
            problems.append(f"{label}: does not verify against ca-bundle.crt for {usage} ({exc})")
    return problems


def _external_stamp(request: ServiceRequest, issuer: str, source: Path) -> dict:
    digest = hashlib.sha256()
    for name in ("tls.crt", "tls.key", "client.crt", "client.key"):
        if (source / name).is_file():
            digest.update(name.encode() + b"\0" + (source / name).read_bytes() + b"\0")
    return {**_stamp(request, issuer), "files": digest.hexdigest()}


def _install_external(
    config_dir: Path,
    requests: list[ServiceRequest],
    now: datetime,
    held: list[ServiceRequest] = (),  # type: ignore[assignment]
) -> Result:
    """Checks every certificate below `external/` first and names every problem at once;
    only a complete, usable set is installed like an issued one."""
    root, result, audit = pki_dir(config_dir), Result(), _Audit(config_dir)
    external = root / EXTERNAL_DIR
    bundle_path = external / "ca-bundle.crt"
    problems: list[str] = []
    bundle = ""
    if not bundle_path.is_file():
        problems.append(f"{EXTERNAL_DIR}/ca-bundle.crt is missing")
    else:
        try:
            bundle = "".join(check_bundle(bundle_path))
        except PkiError as exc:
            problems.append(str(exc).replace(str(root) + "/", ""))
    for request in requests:
        for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
            if wanted:
                problems += _check_external_leaf(
                    external / request.module / request.name, request, kind,
                    bundle_path if bundle else None, now,
                )  # fmt: skip
    if problems:
        raise PkiError(
            f"{MODE_KEY}=external: the certificates below {external} cannot be used; nothing "
            "was changed:\n  " + "\n  ".join(problems)
        )
    issuer = "external:" + hashlib.sha256(bundle.encode("utf-8")).hexdigest()
    try:
        common.ensure_dir(root)
        for request in requests:
            source = external / request.module / request.name
            directory = root / request.module / request.name
            stamp = _external_stamp(request, issuer, source)
            locked = _locked_out(directory)
            try:
                before = _read_stamp(directory)
            except PermissionError:
                result.warnings.append(_needs_root(request, directory))
                continue
            if before == stamp and _read(directory / "ca.crt") == bundle:
                if _hand_over(directory, request):
                    audit.row("certificate", request.label, "handed_over", "hand_over")
                    result.handed_over.append(request.label)
                continue
            if locked:
                if _missing(directory, request):
                    raise PkiError(_needs_root(request, directory))
                result.warnings.append(_needs_root(request, directory))
                continue
            audit.before()
            common.ensure_dir(directory)
            os.chmod(directory, 0o700)
            _owner(directory, request.uid)
            for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
                for suffix, private in (("key", True), ("crt", False)):
                    target = directory / f"{kind}.{suffix}"
                    if not wanted:
                        target.unlink(missing_ok=True)
                        continue
                    tmp = directory / f".{kind}.{suffix}"
                    tmp.unlink(missing_ok=True)
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                 0o600 if private else 0o644)  # fmt: skip
                    with os.fdopen(fd, "wb") as handle:
                        handle.write((source / f"{kind}.{suffix}").read_bytes())
                    _owner(tmp, request.uid)
                    os.replace(tmp, target)  # the key first, as for an issued leaf
            _write_service(root / "ca", root, request, bundle, issuer, certificates=False,
                           stamp=stamp)  # fmt: skip
            audit.row("certificate", request.label, "installed", "install")
            (result.issued if before is None else result.renewed).append(request.label)
            _warn_owner(request, result)
        _note_held(held, result)
        _remove_unrequested(root, [*requests, *held], audit, result)
        pems = [(pem, "external") for pem in _pems(bundle)]
        if _read(root / "ca-bundle.crt") != bundle:
            common.atomic_write(root / "ca-bundle.crt", bundle)
        _write_inventory(root, requests, pems, "external", held)
        _write_trust_bundle(config_dir, bundle)
    finally:
        audit.close()
    return result


# ─────────────────────────────────────────────────────────────────────────
# purge
# ─────────────────────────────────────────────────────────────────────────


def purge(config_dir: Path, *, ca: bool = False) -> list[str]:
    """Deletes what the PKI wrote for the services (their directories with `request.json`,
    `ca-bundle.crt`, `inventory.json`) and, with `ca`, the CA. Other files in the PKI
    directory, the edge CA and the `external/` input stay. The next run issues everything
    again (with `ca`: from a new CA). Returns what was deleted."""
    root, removed, audit = pki_dir(config_dir), [], _Audit(config_dir)
    with _locked(config_dir):
        try:
            issued = list(_issued_dirs(root))
            foreign = [str(d) for _, d in issued if _locked_out(d)]
            if foreign:
                raise PkiError(
                    f"{', '.join(foreign)} belong(s) to another account; run the purge as "
                    "root ('sudo tools/papaia-ctl pki purge'). Nothing was deleted."
                )
            for module_dir, directory in issued:
                audit.before()
                shutil.rmtree(directory)
                removed.append(f"{module_dir.name}/{directory.name}")
                if not any(module_dir.iterdir()):
                    module_dir.rmdir()
            for name in ("ca-bundle.crt", "inventory.json"):
                if (root / name).is_file():
                    audit.before()
                    (root / name).unlink()
                    removed.append(name)
            if removed:
                audit.row("pki", "issued-files", "purged", "purge")
            if ca and (root / "ca").is_dir():
                audit.before()
                shutil.rmtree(root / "ca")
                removed.append("ca")
                audit.row("ca", "papaia-platform-ca", "purged", "ca_purge")
            if removed:
                _write_trust_bundle(config_dir, "")
        finally:
            audit.close()
    return removed


def _iso(value: datetime) -> str:
    return value.strftime(_TIME)


def _write_inventory(root: Path, requests: list[ServiceRequest], pems: list,
                     source: str = "pki", held: list[ServiceRequest] = ()) -> None:  # fmt: skip
    services = []
    known = {
        (s.get("module"), s.get("name")): s
        for s in (read_inventory(root.parent) or {}).get("services", [])
    }
    for request in sorted(requests, key=lambda r: r.label):
        directory = root / request.module / request.name
        entry: dict = {
            "module": request.module,
            "name": request.name,
            "dns": list(request.dns),
            "client": request.client,
        }
        try:
            entry["generation"] = int((directory / "generation").read_text(encoding="ascii"))
            for kind, key in (("tls", "server_not_after"), ("client", "client_not_after")):
                cert = directory / f"{kind}.crt"
                if cert.is_file():
                    entry[key] = _iso(_not_after(cert.read_text(encoding="utf-8")))
        except PermissionError:
            # A directory this account cannot read keeps the entry of the run before.
            if (request.module, request.name) in known:
                services.append(known[(request.module, request.name)])
            continue
        services.append(entry)
    for request in sorted(held, key=lambda r: r.label):
        directory = root / request.module / request.name
        entry = {
            "module": request.module, "name": request.name, "dns": list(request.dns),
            "client": request.client, "state": "held", "reason": request.hold,
        }
        # The certificate set aside is still valid until it ends: the inventory says when.
        absent = True  # no certificate is where a service reads it
        for kind, key in (("tls", "server_not_after"), ("client", "client_not_after")):
            for cert in (directory / f"{kind}.crt", directory / f"{kind}.crt{HELD_SUFFIX}"):
                try:
                    if cert.is_file():
                        absent = absent and cert.name.endswith(HELD_SUFFIX)
                        entry[key] = _iso(_not_after(cert.read_text(encoding="utf-8")))
                        break
                except PermissionError:
                    absent = False  # cannot be looked at: not known to be gone
                except PkiError:
                    continue
        # Held with the files left in place: the names they were issued for stay this
        # add-on's (`_in_use`), as the run before recorded them, not as the block reads now.
        before = known.get((request.module, request.name))
        if request.keep and not absent and before is not None and _counts(before):
            entry.update(
                dns=list(before.get("dns") or []), client=bool(before.get("client")), keep=True
            )
        services.append(entry)
    inventory = {
        "format": FORMAT,
        "source": source,
        "ca": [
            {
                "subject": _subject(pem),
                "sha256": _fingerprint(pem),
                "not_after": _iso(_not_after(pem)),
                "role": role,
            }
            for pem, role in pems
        ],
        "services": services,
    }
    text = json.dumps(inventory, indent=2) + "\n"
    path = root / "inventory.json"
    if not path.is_file() or path.read_text(encoding="utf-8") != text:
        common.atomic_write(path, text)


def read_inventory(config_dir: Path) -> dict | None:
    path = pki_dir(config_dir) / "inventory.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def status(config_dir: Path, now: datetime | None = None) -> dict:
    """Every certificate of the inventory with its end and days left. `attention` names
    those that need a look: a leaf under LEAF_WARN_DAYS, the active or staged CA under
    CA_WARN_DAYS; `inventory` is False before the first run."""
    now = now or datetime.now(timezone.utc)
    found = read_inventory(config_dir)
    inventory = found or {"ca": [], "services": []}
    attention: list[str] = []
    rows = [
        (f"ca {ca['subject']} ({ca['role']})", ca["not_after"],
         CA_WARN_DAYS if ca["role"] in ("active", "staged", "external") else None)
        for ca in inventory["ca"]
    ]  # fmt: skip
    for service in inventory["services"]:
        label = f"{service['module']}/{service['name']}"
        if service.get("state") == "held":
            attention.append(f"{label} (held: {service.get('reason', '')})")
        for key, file in (("server_not_after", "tls.crt"), ("client_not_after", "client.crt")):
            if key in service:
                rows.append((f"{label}/{file}", service[key], LEAF_WARN_DAYS))
    certificates = []
    for label, end, limit in rows:
        days = (datetime.strptime(end, _TIME).replace(tzinfo=timezone.utc) - now).days
        certificates.append({"certificate": label, "not_after": end, "days_left": days})
        if limit is not None and days < limit:
            attention.append(label)
    return {
        "format": FORMAT,
        "inventory": found is not None,
        "source": inventory.get("source", "pki"),
        "certificates": certificates,
        "attention": attention,
    }


def warn_days(config_dir: Path, path: Path) -> int | None:
    """The days under which `doctor certs` warns for a file of the platform PKI: a leaf
    LEAF_WARN_DAYS, the active or staged CA CA_WARN_DAYS; None for any other file."""
    root = pki_dir(config_dir)
    try:
        relative = path.relative_to(root)
    except ValueError:
        return None
    if relative.parts in (("ca", "ca.crt"), ("ca", "next.crt")):
        return CA_WARN_DAYS
    if (
        len(relative.parts) == 3
        and relative.parts[0] not in ("ca", EDGE_DIR, EXTERNAL_DIR)
        and relative.name in ("tls.crt", "client.crt")
    ):
        return LEAF_WARN_DAYS
    return None


def doctor_files(config_dir: Path) -> list[Path]:
    """The certificates `doctor certs` checks besides the Keycloak ones: the platform CA,
    every service certificate and the trust bundle."""
    root = pki_dir(config_dir)
    files = sorted((root / "ca").glob("ca.crt")) + sorted((root / "ca").glob("next.crt"))
    files += sorted(root.glob("*/*/tls.crt")) + sorted(root.glob("*/*/client.crt"))
    # What a name conflict set aside is still valid until it ends (`doctor certs` shows it).
    files += sorted(root.glob(f"*/*/tls.crt{HELD_SUFFIX}"))
    files += sorted(root.glob(f"*/*/client.crt{HELD_SUFFIX}"))
    trust = trust_bundle_path(config_dir)
    return files + ([trust] if trust.is_file() else [])


# ─────────────────────────────────────────────────────────────────────────
# company CA bundle
# ─────────────────────────────────────────────────────────────────────────


def check_bundle(path: Path) -> list[str]:
    """The certificates of a company CA bundle as PEM blocks, each checked: readable, a CA
    certificate, not expired. PkiError with the reason otherwise."""
    try:
        if path.stat().st_size > MAX_BUNDLE_BYTES:
            raise PkiError(f"{path}: larger than {MAX_BUNDLE_BYTES // 1024} KiB")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or "not a text file"
        raise PkiError(f"{path}: cannot be read ({reason})") from None
    if "PRIVATE KEY" in text:
        raise PkiError(f"{path}: contains a private key; only certificates belong in it")
    blocks = [
        "\n".join(line.strip() for line in m.group(0).splitlines() if line.strip())
        for m in _PEM_RE.finditer(text)
    ]
    if not blocks:
        raise PkiError(f"{path}: no certificate in PEM form (-----BEGIN CERTIFICATE-----)")
    for number, pem in enumerate(blocks, 1):
        try:
            _openssl(["x509", "-noout"], stdin=pem + "\n")
        except PkiError:
            raise PkiError(f"{path}: certificate {number} is not readable") from None
        name = _subject(pem + "\n")
        if not _is_ca(pem + "\n"):
            raise PkiError(f"{path}: certificate {number} ({name}) is not a CA certificate")
        if _not_after(pem + "\n") <= datetime.now(timezone.utc):
            raise PkiError(f"{path}: certificate {number} ({name}) has expired")
    return [pem + "\n" for pem in blocks]


def _is_ca(pem: str) -> bool:
    """Whether the Basic Constraints extension itself says CA:TRUE; a subject or another
    extension that contains the text does not count."""
    try:
        out = _openssl(["x509", "-noout", "-ext", "basicConstraints"], stdin=pem)
    except PkiError as exc:  # the certificate was readable: this openssl lacks `-ext`
        raise PkiError(
            f"{exc}; checking a CA bundle needs OpenSSL 1.1.1 or later (`x509 -ext`)"
        ) from None
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if not lines or not lines[0].startswith("X509v3 Basic Constraints"):
        return False
    return any(part.strip() == "CA:TRUE" for line in lines[1:] for part in line.split(","))


def _write_trust_bundle(config_dir: Path, platform_bundle: str) -> None:
    company = _company_path(config_dir)
    text = platform_bundle + (company.read_text(encoding="utf-8") if company.is_file() else "")
    path = trust_bundle_path(config_dir)
    if not path.is_file() or path.read_text(encoding="utf-8") != text:
        common.atomic_write(path, text)
        os.chmod(path, 0o644)
    common.share_dir(path.parent)


def import_bundle(config_dir: Path, path: Path) -> int:
    """Checks the company bundle at `path`, keeps it and rebuilds the trust bundle.
    Returns the number of certificates."""
    pems = check_bundle(path)
    with _locked(config_dir):
        return _import_bundle(config_dir, pems)


def _import_bundle(config_dir: Path, pems: list[str]) -> int:
    audit = _Audit(config_dir)
    try:
        audit.before()
        common.atomic_write(_company_path(config_dir), "".join(pems))
        platform_bundle = pki_dir(config_dir) / "ca-bundle.crt"
        _write_trust_bundle(
            config_dir,
            platform_bundle.read_text(encoding="utf-8") if platform_bundle.is_file() else "",
        )
        audit.row("trust_bundle", "company", "imported", "trust_import",
                  detail={"count": len(pems)})
    finally:
        audit.close()
    return len(pems)

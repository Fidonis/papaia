"""Signing secrets of catalog events between provider and consumer add-ons (addon_api 23).

An add-on that emits the events of one of its `exposes` entries (the provider, first case:
the Paperless add-on's `document.added@1`) and an add-on that receives catalog events (the
consumer, Flow) share one signing secret and the receiver's address. The core makes the
secret and renders both into the two bundles, so no operator types either.

Declarations in `papaia-app.yaml` (the kit's `exposes` entry is closed, so they sit beside
it):

    events:
      send:                                  # provider side
        - entry: paperless.documents         # an own exposes entry that declares events
          url_env: PAPERLESS_EVENTS_TARGET_URL
          secret_env: PAPERLESS_EVENTS_SECRET
      receive:                               # consumer side
        entry: flow.links                    # an own exposes entry with an address
        path: /links/{entry_slug}/events     # placeholders {provider} {entry} {entry_slug}
        secret_env_prefix: FLOW_EVENT_SECRET_

For each `send` entry of an active add-on and the active add-on that receives (one per
entry; with several, the first by name, and a note), the render

* keeps one secret at `security/events/<entry>/<consumer>/secret` (folders 0700, file
  0600, 32 random bytes in base64): made once, never rotated by a render (sticky);
* writes the receiver's address (the scheme, host and port of the receiving entry's
  catalog address, then `path` with the placeholders filled) into `url_env` and the secret
  into `secret_env` of the provider's bundle `.env`; the provider appends `/<event>`;
* writes the secret into `<secret_env_prefix><ENTRY>` of the consumer's bundle `.env`
  (`ENTRY` = the entry id in upper case, `.` and `-` as `_`), one key per provider entry.

When a side goes away (switched off, uninstalled, the declaration dropped), the next render
removes the secret, empties the provider's two keys and drops the consumer's key. Every
creation and removal of a secret is one `papaia.audit/1` row without the value. A bundle
that changed takes effect at the add-on's next start, which a note names.

Delivery itself (CloudEvents 1.0, HMAC-SHA256 over `<webhook-id>.<webhook-timestamp>.
<bound>` and the body, Standard Webhooks headers) is the two add-ons' business; the core
only provisions. `papaia-ctl events list` shows what is provisioned, `--check` reports a
missing secret or one no delivery uses. `papaia-ctl events rotate` replaces one secret: the
provider gets the new one, the consumer the new one and, until the overlap window ends,
the old one (`<prefix><ENTRY>_PREVIOUS`, `<prefix><ENTRY>_PREVIOUS_NOT_AFTER`).

A core profile sends the same way (Fidonis/papaia#867). Its send declarations are fixed in
`CORE_SENDS`, by profile, instead of a manifest: the provider is `core:<profile>`, its bundle
the profile's own env file, and besides the address and the secret it gets the event
source and, for an https receiver, the CA bundle of the platform. The source is
`urn:papaia:addon:<entry slug>` (`qdrant.ingest` -> `urn:papaia:addon:qdrant-ingest`), the
same rule as for an add-on: the receiver derives the link from the entry and accepts a
structured CloudEvent only with that source (CORE-P09 of Fidonis/papaia-flow#70,
Fidonis/papaia#882). A core send counts only while its profile is on for the installation
and the profile's `exposes.yaml` declares the entry with `events`; until then nothing is
rendered for it. While nobody receives its events, the profile's env file
gets no new key.
"""

from __future__ import annotations

import base64
import os
import re
import secrets as _secrets
import shutil
import stat
import string
import sys
import time
import urllib.parse
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import addon_core_env, common, deployment

KEY = "events"
EVENTS_ROOT = "security/events"
SECRET_FILE = "secret"
PREVIOUS_FILE = "previous"
PREVIOUS_NOT_AFTER_FILE = "previous-not-after"
PREVIOUS_SUFFIX = "_PREVIOUS"
NOT_AFTER_SUFFIX = "_PREVIOUS_NOT_AFTER"
DEFAULT_OVERLAP_HOURS = 24
MAX_OVERLAP_HOURS = 14 * 24
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
SECRET_BYTES = 32
_MAX_SECRET_FILE = 512
_MAX_SENDS = 32
_PLACEHOLDERS = frozenset({"provider", "entry", "entry_slug"})
_ENV_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
_PREFIX_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,40}_\Z")
_ENTRY_RE = re.compile(r"\A[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+\Z")
_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\Z")
_PATH_RE = re.compile(r"\A/[A-Za-z0-9._~/{}-]{0,200}\Z")
_SECRET_RE = re.compile(r"\A[A-Za-z0-9+/]{43}=\Z")
_FORMATTER = string.Formatter()
_SEND_FIELDS = frozenset({"entry", "url_env", "secret_env"})
_RECEIVE_FIELDS = frozenset({"entry", "address", "path", "secret_env_prefix", "secrets_env"})
_ADDRESS_FIELDS = frozenset({"service", "port", "scheme"})
_SERVICE_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\Z")


class EventsError(ValueError):
    """A malformed `events` declaration or a secret file that is not one."""


@dataclass(frozen=True)
class Send:
    addon: str
    entry: str
    url_env: str
    secret_env: str


@dataclass(frozen=True)
class CoreSend:
    """The send declaration of a core profile: `env` is its bundle below the configuration
    directory; `source_env` gets the event source (`event_source`), `ca_env` the CA bundle
    for an https receiver."""

    send: Send
    directory: str
    env: str
    source_env: str
    ca_env: str
    ca_file: str


# The ingester of the profile rag reports the documents it adds, changes and removes
# (`document.added@1`, `document.updated@1`, `document.removed@1`), declared in its catalog
# entry `qdrant.ingest` (src/ai/rag/exposes.yaml, Fidonis/papaia#868).
CORE_SENDS: dict[str, CoreSend] = {
    "rag": CoreSend(
        Send("core:rag", "qdrant.ingest", "QI_EVENTS_TARGET_URL", "QI_EVENTS_SECRET"),
        "src/ai/rag", "ai/rag/.env", "QI_EVENTS_SOURCE", "QI_EVENTS_CA_FILE",
        "/certs/trust/ca-bundle.pem",
    ),
}
CORE_PREFIX = "core:"
# The CloudEvents source of a delivery to a receiver of the catalog: the link the receiver
# derives from the entry, for an add-on and a core profile alike.
SOURCE_PREFIX = "urn:papaia:addon:"


@dataclass(frozen=True)
class Receive:
    addon: str
    entry: str | None  # an own exposes entry with an address, or
    path: str
    secret_env_prefix: str
    address: tuple[str, int, str] | None = None  # (service, port, scheme) of an own service
    secrets_env: str | None = None  # one key with every secret (a compose service passes it)

    @property
    def target(self) -> str:
        return self.entry or f"service {self.address[0] if self.address else '?'}"


@dataclass(frozen=True)
class Delivery:
    provider: str
    entry: str
    events: tuple[str, ...]  # "<name>@<version>"
    consumer: str
    url: str
    send: Send
    receive: Receive


# ── declarations ──────────────────────────────────────────────────────────────


def _exposes_ids(manifest: dict) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for entry in manifest.get("exposes") or ():
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            found[entry["id"]] = entry
    return found


def declarations(manifest: dict, name: str) -> tuple[list[Send], Receive | None]:
    """The `events` declaration of add-on `name`: its `send` entries and its `receive`.
    Raises EventsError naming the field."""
    section = manifest.get(KEY) if isinstance(manifest, dict) else None
    if section is None:
        return [], None
    if not isinstance(section, dict):
        raise EventsError("events: must be a mapping with `send` and/or `receive`")
    unknown = sorted(str(key) for key in set(section) - {"send", "receive"})
    if unknown:
        raise EventsError(f"events has unknown field(s): {', '.join(unknown)}")
    own = _exposes_ids(manifest)
    sends: list[Send] = []
    raw_sends = section.get("send")
    if raw_sends is not None:
        if not isinstance(raw_sends, list) or not raw_sends or len(raw_sends) > _MAX_SENDS:
            raise EventsError(f"events.send must list 1 to {_MAX_SENDS} entries")
        env_used: dict[str, str] = {}
        for index, raw in enumerate(raw_sends):
            where = f"events.send[{index}]"
            if not isinstance(raw, dict):
                raise EventsError(f"{where} must be a mapping with entry, url_env, secret_env")
            unknown = sorted(str(key) for key in set(raw) - _SEND_FIELDS)
            if unknown:
                raise EventsError(f"{where} has unknown field(s): {', '.join(unknown)}")
            entry = raw.get("entry")
            if not isinstance(entry, str) or entry not in own:
                raise EventsError(f"{where}.entry must name an exposes entry of '{name}'")
            if not own[entry].get("events"):
                raise EventsError(f"{where}.entry '{entry}' declares no events")
            if any(send.entry == entry for send in sends):
                raise EventsError(f"{where}.entry '{entry}' is listed twice")
            for field in ("url_env", "secret_env"):
                value = raw.get(field)
                if not isinstance(value, str) or not _ENV_RE.match(value):
                    raise EventsError(f"{where}.{field} must be an environment variable name")
                if addon_core_env.owned(value):
                    raise EventsError(f"{where}.{field} {value} is a key the core owns")
                if value in env_used:
                    raise EventsError(f"{where}.{field} {value} is also {env_used[value]}")
                env_used[value] = f"{where}.{field}"
            sends.append(Send(name, entry, raw["url_env"], raw["secret_env"]))
    receive = None
    raw_receive = section.get("receive")
    if raw_receive is not None:
        where = "events.receive"
        if not isinstance(raw_receive, dict):
            raise EventsError(f"{where} must be a mapping with entry, path, secret_env_prefix")
        unknown = sorted(str(key) for key in set(raw_receive) - _RECEIVE_FIELDS)
        if unknown:
            raise EventsError(f"{where} has unknown field(s): {', '.join(unknown)}")
        entry = raw_receive.get("entry")
        raw_address = raw_receive.get("address")
        if (entry is None) == (raw_address is None):
            raise EventsError(f"{where} needs exactly one of `entry` and `address`")
        address = None
        if entry is not None:
            if not isinstance(entry, str) or entry not in own:
                raise EventsError(f"{where}.entry must name an exposes entry of '{name}'")
            if not isinstance(own[entry].get("address"), dict):
                raise EventsError(f"{where}.entry '{entry}' has no address")
        else:
            address = _receive_address(raw_address, f"{where}.address")
        path = raw_receive.get("path")
        if not isinstance(path, str) or not _PATH_RE.match(path) or "//" in path:
            raise EventsError(f"{where}.path must be an absolute path")
        try:
            fields = {f for _, f, _, _ in _FORMATTER.parse(path) if f is not None}
        except ValueError:
            raise EventsError(f"{where}.path has an unbalanced placeholder") from None
        if fields - _PLACEHOLDERS:
            raise EventsError(
                f"{where}.path may use only {{provider}}, {{entry}} and {{entry_slug}}"
            )
        prefix = raw_receive.get("secret_env_prefix")
        if not isinstance(prefix, str) or not _PREFIX_RE.match(prefix):
            raise EventsError(
                f"{where}.secret_env_prefix must be an upper-case prefix ending in `_`"
            )
        if any(key.startswith(prefix) for key in addon_core_env.KEYS):
            raise EventsError(f"{where}.secret_env_prefix {prefix} covers a key the core owns")
        secrets_env = raw_receive.get("secrets_env")
        if secrets_env is not None:
            if not isinstance(secrets_env, str) or not _ENV_RE.match(secrets_env):
                raise EventsError(f"{where}.secrets_env must be an environment variable name")
            if addon_core_env.owned(secrets_env) or secrets_env.startswith(prefix):
                raise EventsError(
                    f"{where}.secrets_env {secrets_env} is a key the core owns or starts"
                    " with secret_env_prefix"
                )
        receive = Receive(name, entry, path, prefix, address, secrets_env)
    if not sends and receive is None:
        raise EventsError("events must declare `send` or `receive`")
    return sends, receive


def _receive_address(raw: object, where: str) -> tuple[str, int, str]:
    if not isinstance(raw, dict):
        raise EventsError(f"{where} must be a mapping with service, port and scheme")
    unknown = sorted(str(key) for key in set(raw) - _ADDRESS_FIELDS)
    if unknown:
        raise EventsError(f"{where} has unknown field(s): {', '.join(unknown)}")
    service, port, scheme = raw.get("service"), raw.get("port"), raw.get("scheme", "http")
    if not isinstance(service, str) or not _SERVICE_RE.match(service):
        raise EventsError(f"{where}.service must name a service of the add-on")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise EventsError(f"{where}.port must be 1 to 65535")
    if scheme not in ("http", "https"):
        raise EventsError(f"{where}.scheme must be http or https")
    return service, port, scheme


def check_manifest(manifest: dict, name: str, addon_path: Path | None = None) -> None:
    """For the compatibility gate: raises EventsError for a malformed declaration. With
    `addon_path`, an `events.receive.address` must name a service of the add-on's own
    docker-compose.yml (no other host, address or URL)."""
    _, receive = declarations(manifest, name)
    if receive is None or receive.address is None or addon_path is None:
        return
    services = _compose_services(Path(addon_path))
    if receive.address[0] not in services:
        raise EventsError(
            f"{name}: events.receive.address.service '{receive.address[0]}' is no service"
            " of the add-on's docker-compose.yml"
        )


def _compose_doc(addon_path: Path) -> dict:
    compose = addon_path / "docker-compose.yml"
    try:
        doc = yaml.safe_load(compose.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _compose_services(addon_path: Path) -> dict:
    services = _compose_doc(addon_path).get("services")
    return services if isinstance(services, dict) else {}


def _unreachable(provider: str, provider_manifest: dict, receive: Receive,
                 consumer_path: Path) -> str | None:
    """Why the provider cannot reach the receiver's own service, or None: the service
    must be on a named network of the consumer that the provider joins
    (`networks.join_addons[].network` with `addon` the consumer)."""
    from . import compat  # compat imports this module

    doc = _compose_doc(consumer_path)
    service = receive.address[0] if receive.address else ""
    body = (doc.get("services") or {}).get(service) or {}
    joined = body.get("networks") if isinstance(body, dict) else None
    declared = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    names = set()
    for key in joined or ():
        config = declared.get(key) if isinstance(key, str) else None
        if isinstance(config, dict) and isinstance(config.get("name"), str):
            names.add(compat._with_defaults(config["name"]))
    joins = set()
    networks = provider_manifest.get("networks")
    for raw in (networks or {}).get("join_addons") or () if isinstance(networks, dict) else ():
        if isinstance(raw, dict) and raw.get("addon") == receive.addon \
                and isinstance(raw.get("network"), str):
            joins.add(compat._with_defaults(raw["network"]))
    if names & joins:
        return None
    return (
        f"'{provider}' joins no network of '{receive.addon}' its service '{service}' is on"
        " (networks.join_addons[].network); the events cannot reach the receiver"
    )


def entry_key(entry: str) -> str:
    """`paperless.documents` -> `PAPERLESS_DOCUMENTS`."""
    return re.sub(r"[.-]", "_", entry).upper()


def entry_slug(entry: str) -> str:
    """`qdrant.ingest` -> `qdrant-ingest`, `demo_doc.events` -> `demo-doc-events`: the entry
    as a link name (`{entry_slug}`), with `-` for `.` and `_`. Flow derives its link name from
    the entry the same way (`platform_catalog.link_name`) and refuses events of another
    source, so the two must not differ."""
    return entry.replace(".", "-").replace("_", "-")


def event_source(entry: str) -> str:
    """The CloudEvents source of the events of `entry`: `urn:papaia:addon:<entry slug>`."""
    return f"{SOURCE_PREFIX}{entry_slug(entry)}"


def _receiver_url(address: str, receive: Receive, provider: str, entry: str) -> str:
    parts = urllib.parse.urlsplit(address)
    path = receive.path.format(provider=provider, entry=entry, entry_slug=entry_slug(entry))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


# ── plan ──────────────────────────────────────────────────────────────────────


def _registered_declarations(
    config_dir: Path, repo_root: Path
) -> tuple[list[Send], list[Receive], dict[str, str], list[tuple[list[Send], Receive | None]]]:
    """The declarations of the active add-ons, per add-on a note for a malformed one (the
    gate refuses it; the render leaves it out), and the declarations of the add-ons that
    are installed but switched off (their bundle loses what the core rendered)."""
    sends: list[Send] = []
    receives: list[Receive] = []
    problems: dict[str, str] = {}
    idle: list[tuple[list[Send], Receive | None]] = []
    for addon in (deployment.load(config_dir) or {}).get("addons") or []:
        name = addon.get("name")
        if not isinstance(name, str) or not addon.get("path"):
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        if not isinstance(manifest, dict) or manifest.get(KEY) is None:
            continue
        try:
            found, receive = declarations(manifest, name)
        except EventsError as exc:
            if addon.get("active"):
                problems[name] = str(exc)
            continue
        if not addon.get("active"):
            idle.append((found, receive))
            continue
        sends.extend(found)
        if receive is not None:
            receives.append(receive)
    active, _ = core_sends(config_dir, repo_root)
    sends.extend(core.send for core in active)
    receives.sort(key=lambda receive: receive.addon)
    return sends, receives, problems, idle


def _declares_events(repo_root: Path, core: CoreSend) -> bool:
    """Whether the profile's exposes.yaml declares the send's entry with events."""
    try:
        doc = yaml.safe_load(
            (Path(repo_root) / core.directory / "exposes.yaml").read_text(encoding="utf-8")
        )
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    entries = doc.get("exposes") if isinstance(doc, dict) else None
    return any(
        isinstance(e, dict) and e.get("id") == core.send.entry and e.get("events")
        for e in entries or ()
    )


def core_sends(config_dir: Path, repo_root: Path) -> tuple[list[CoreSend], list[CoreSend]]:
    """The core sends that count (profile on, entry declared with events) and the others,
    whose bundle loses what the core rendered into it."""
    root = common.parse_env_file(Path(config_dir) / ".env")
    profiles = common.cluster_profiles(root)
    active: list[CoreSend] = []
    idle: list[CoreSend] = []
    for profile, core in sorted(CORE_SENDS.items()):
        if profile in profiles and _declares_events(repo_root, core):
            active.append(core)
        else:
            idle.append(core)
    return active, idle


def _core(name: str) -> CoreSend | None:
    if not name.startswith(CORE_PREFIX):
        return None
    return CORE_SENDS.get(name[len(CORE_PREFIX):])


def plan(config_dir: Path, repo_root: Path) -> tuple[list[Delivery], list[str]]:
    """The deliveries of the installation (provider entry -> consumer) and notes.

    Raises EventsError when deliveries are declared but the catalog cannot be built: the
    receiver's address comes from it."""
    deliveries, notes, warnings = _plan(config_dir, repo_root)
    return deliveries, notes + warnings


def _plan(
    config_dir: Path, repo_root: Path
) -> tuple[list[Delivery], list[str], list[str]]:
    """As plan, with the warnings apart: a receiver's own service without an address (no
    certificate under module TLS, for example) or out of the provider's reach."""
    sends, receives, problems, _ = _registered_declarations(config_dir, repo_root)
    notes = [f"addon '{name}': {reason}; its event declaration is left out"
             for name, reason in sorted(problems.items())]
    warnings: list[str] = []
    if not sends or not receives:
        return [], notes, warnings
    from . import catalog  # catalog imports compat, which imports this module

    try:
        doc = catalog.build(config_dir, repo_root)
    except catalog.CatalogError as exc:
        raise EventsError(f"the platform catalog cannot be built: {exc}") from None
    entries = {e["id"]: e for e in (doc or {}).get("services") or [] if isinstance(e, dict)}
    deliveries: list[Delivery] = []
    for send in sends:
        candidates = [r for r in receives if r.addon != send.addon]
        if not candidates:
            continue
        if len(candidates) > 1:
            notes.append(
                f"entry '{send.entry}' of '{send.addon}': several add-ons receive events"
                f" ({', '.join(r.addon for r in candidates)}); only '{candidates[0].addon}'"
                " gets them"
            )
        receive = candidates[0]
        source = entries.get(send.entry, {})
        if receive.address is not None:
            service, port, scheme = receive.address
            try:
                address = catalog.module_service_address(
                    config_dir, repo_root, receive.addon,
                    {"service": service, "port": port, "scheme": scheme},
                    f"{receive.addon}: events.receive.address",
                )
            except catalog.CatalogError as exc:
                warnings.append(f"entry '{send.entry}' of '{send.addon}': {exc}; no delivery")
                continue
            sources = _active_sources(config_dir, repo_root)
            if send.addon in sources and receive.addon in sources:
                reason = _unreachable(
                    send.addon, sources[send.addon][0], receive, sources[receive.addon][1]
                )
                if reason is not None:
                    warnings.append(f"entry '{send.entry}' of '{send.addon}': {reason}")
        else:
            address = entries.get(receive.entry or "", {}).get("address")
        if not isinstance(address, str) or source.get("provider") != send.addon:
            notes.append(
                f"entry '{send.entry}' of '{send.addon}': the catalog has no address for"
                f" '{receive.target}' of '{receive.addon}'; no delivery"
            )
            continue
        events = tuple(
            f"{ev.get('name')}@{ev.get('version')}" for ev in source.get("events") or ()
            if isinstance(ev, dict)
        )
        deliveries.append(Delivery(
            send.addon, send.entry, events, receive.addon,
            _receiver_url(address, receive, send.addon, send.entry), send, receive,
        ))
    return deliveries, notes, warnings


def _active_sources(config_dir: Path, repo_root: Path) -> dict[str, tuple[dict, Path]]:
    """Manifest and directory of every active add-on."""
    found: dict[str, tuple[dict, Path]] = {}
    for addon in (deployment.load(config_dir) or {}).get("addons") or []:
        name = addon.get("name")
        if not isinstance(name, str) or not addon.get("path") or not addon.get("active"):
            continue
        path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        if isinstance(manifest, dict):
            found[name] = (manifest, Path(path))
    return found


# ── secrets ───────────────────────────────────────────────────────────────────


def secret_dir(config_dir: Path, entry: str, consumer: str) -> Path:
    return Path(config_dir) / EVENTS_ROOT / entry / consumer


def secret_ref(entry: str, consumer: str) -> str:
    """The secret of one delivery, relative to the configuration directory."""
    return f"{EVENTS_ROOT}/{entry}/{consumer}/{SECRET_FILE}"


def _private_dir(directory: Path) -> None:
    if directory.is_symlink():
        raise EventsError(f"{directory} is a symbolic link; remove it and start again")
    common.ensure_dir(directory)
    os.chmod(directory, 0o700)


def _read_secret_file(path: Path) -> str | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_SECRET_FILE:
        raise EventsError(f"{path} is not a secret file; remove it and start again")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        value = handle.read(_MAX_SECRET_FILE + 1).decode("ascii", "replace")
    if not _SECRET_RE.match(value):
        raise EventsError(f"{path} does not hold a valid secret; remove it and start again")
    return value


def read_secret(config_dir: Path, entry: str, consumer: str) -> str | None:
    """The stored secret, or None. Raises EventsError for a file that is a symbolic link,
    too large or not a secret: it is never passed on."""
    return _read_secret_file(secret_dir(config_dir, entry, consumer) / SECRET_FILE)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_STAMP)


def read_previous(config_dir: Path, entry: str, consumer: str) -> tuple[str, datetime] | None:
    """The secret a rotation replaced and the end of its overlap window, or None.
    Raises EventsError for a malformed pair."""
    directory = secret_dir(config_dir, entry, consumer)
    value = _read_secret_file(directory / PREVIOUS_FILE)
    if value is None:
        return None
    path = directory / PREVIOUS_NOT_AFTER_FILE
    try:
        raw = path.read_text(encoding="ascii").strip() if not path.is_symlink() else ""
        not_after = datetime.strptime(raw, _STAMP).replace(tzinfo=timezone.utc)
    except (OSError, ValueError):
        raise EventsError(f"{path} does not hold an end time; remove both files") from None
    return value, not_after


def _drop_previous(directory: Path) -> None:
    for name in (PREVIOUS_FILE, PREVIOUS_NOT_AFTER_FILE):
        try:
            (directory / name).unlink()
        except FileNotFoundError:
            pass


def _new_secret() -> str:
    return base64.b64encode(_secrets.token_bytes(SECRET_BYTES)).decode("ascii")


def _audit(config_dir: Path, operation: str, event: str, detail: dict,
           correlation: str | None) -> None:
    from . import images  # images is heavy; only the writers need it

    row = images._row(operation, event, detail, correlation)
    row["effect"] = "delete" if event.endswith("removed") else "write"
    images.append_audit(config_dir, row)


def _ensure_secret(config_dir: Path, delivery: Delivery, operation: str,
                   correlation: str | None) -> str:
    current = read_secret(config_dir, delivery.entry, delivery.consumer)
    if current is not None:
        return current
    root = Path(config_dir) / EVENTS_ROOT
    for directory in (root, root / delivery.entry,
                      secret_dir(config_dir, delivery.entry, delivery.consumer)):
        _private_dir(directory)
    value = _new_secret()
    common.atomic_write_private(
        secret_dir(config_dir, delivery.entry, delivery.consumer) / SECRET_FILE, value
    )
    _audit(config_dir, operation, "event_secret_created",
           {"provider": delivery.provider, "entry": delivery.entry,
            "consumer": delivery.consumer}, correlation)
    return value


def stored(config_dir: Path) -> list[tuple[str, str]]:
    """Every (entry, consumer) with a folder under security/events/, sorted."""
    root = Path(config_dir) / EVENTS_ROOT
    if not root.is_dir() or root.is_symlink():
        return []
    found = []
    for entry_dir in sorted(root.iterdir()):
        if not entry_dir.is_dir() or entry_dir.is_symlink():
            continue
        for consumer_dir in sorted(entry_dir.iterdir()):
            if consumer_dir.is_dir() and not consumer_dir.is_symlink():
                found.append((entry_dir.name, consumer_dir.name))
    return found


def _remove_secret(config_dir: Path, entry: str, consumer: str, operation: str,
                   correlation: str | None) -> None:
    directory = secret_dir(config_dir, entry, consumer)
    shutil.rmtree(directory, ignore_errors=True)
    parent = directory.parent
    try:
        parent.rmdir()  # only when empty
    except OSError:
        pass
    _audit(config_dir, operation, "event_secret_removed",
           {"entry": entry, "consumer": consumer}, correlation)


# ── bundles ───────────────────────────────────────────────────────────────────


def _bundle_env(config_dir: Path, name: str) -> Path:
    core = _core(name)
    if core is not None:
        return Path(config_dir) / core.env
    return Path(config_dir) / "addons" / name / ".env"


def _core_values(send: Send, url: str = "") -> dict[str, str]:
    """The source and the CA of a core send, empty without a delivery."""
    core = _core(send.addon)
    if core is None:
        return {}
    https = url.startswith("https://")
    return {
        core.source_env: event_source(send.entry) if url else "",
        core.ca_env: core.ca_file if https else "",
    }


def _start_hint(name: str) -> str:
    return "'papaia-ctl start'" if name.startswith(CORE_PREFIX) else (
        f"'papaia-ctl addon start {name}'"
    )


def update_env(path: Path, values: dict[str, str], drop_prefix: str | None = None) -> bool:
    """Set `values` in the env file at `path`, keep every other line, drop the keys that
    start with `drop_prefix` and are not in `values`. Written owner-only (the bundle holds
    secrets), and only when something changed. Returns whether it did."""
    original = path.read_text(encoding="utf-8") if path.is_file() else ""
    lines: list[str] = []
    seen: set[str] = set()
    for raw in original.splitlines():
        stripped = raw.strip()
        key = stripped.partition("=")[0].strip() if "=" in stripped and \
            not stripped.startswith("#") else ""
        if key in values:
            if key not in seen:
                lines.append(f"{key}={values[key]}")
                seen.add(key)
            continue
        if key and drop_prefix and key.startswith(drop_prefix):
            continue
        lines.append(raw)
    missing = [key for key in values if key not in seen]
    if missing:
        if lines and lines[-1].strip():
            lines.append("")
        lines += [f"{key}={values[key]}" for key in missing]
    text = "".join(f"{line}\n" for line in lines)
    if text == original:
        return False
    common.write_env_text(path, text)
    return True


# ── render ────────────────────────────────────────────────────────────────────


def render(
    config_dir: Path,
    repo_root: Path,
    *,
    operation: str = "render",
    starting: Collection[str] = (),
    correlation: str | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Provision the secrets and render both sides of every delivery; remove what no
    delivery uses. Returns the names of the add-ons whose bundle changed. `starting`
    names add-ons that start right after this (no note for them). The secret a rotation
    replaced reaches the consumer until its overlap window ends; the next render after
    that removes it."""
    config_dir = Path(config_dir)
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    sends, receives, _, idle = _registered_declarations(config_dir, repo_root)
    try:
        deliveries, notes = plan(config_dir, repo_root)
    except EventsError as exc:
        # No address, no change: what is provisioned stays until the catalog builds.
        print(f"WARNING: event delivery: {exc}; nothing changed", file=sys.stderr)
        return []
    for note in notes:
        print(f"NOTE: event delivery: {note}", file=sys.stderr)
    wanted = {(d.entry, d.consumer): d for d in deliveries}
    for entry, consumer in stored(config_dir):
        if (entry, consumer) not in wanted:
            _remove_secret(config_dir, entry, consumer, operation, correlation)
    provider_values: dict[str, dict[str, str]] = {}
    for send in sends:
        provider_values.setdefault(send.addon, {}).update(
            {send.url_env: "", send.secret_env: "", **_core_values(send)}
        )
    consumer_values: dict[str, dict[str, str]] = {r.addon: {} for r in receives}
    collected: dict[str, list[str]] = {r.addon: [] for r in receives if r.secrets_env}
    for delivery in deliveries:
        try:
            secret = _ensure_secret(config_dir, delivery, operation, correlation)
        except EventsError as exc:
            # Never passed on: both sides stay without it until the file is replaced.
            print(f"WARNING: event delivery: {exc}", file=sys.stderr)
            continue
        provider_values[delivery.provider].update({
            delivery.send.url_env: delivery.url, delivery.send.secret_env: secret,
            **_core_values(delivery.send, delivery.url),
        })
        key = delivery.receive.secret_env_prefix + entry_key(delivery.entry)
        consumer_values[delivery.consumer][key] = secret
        try:
            previous = read_previous(config_dir, delivery.entry, delivery.consumer)
        except EventsError as exc:
            print(f"WARNING: event delivery: {exc}", file=sys.stderr)
            previous = None
        item = f"{entry_slug(delivery.entry)}:{secret}"
        if previous is not None and previous[1] > moment:
            consumer_values[delivery.consumer][key + PREVIOUS_SUFFIX] = previous[0]
            consumer_values[delivery.consumer][key + NOT_AFTER_SUFFIX] = _stamp(previous[1])
            item += f":{previous[0]}:{int(previous[1].timestamp())}"
        if delivery.consumer in collected:
            collected[delivery.consumer].append(item)
        if previous is not None and previous[1] <= moment:
            _drop_previous(secret_dir(config_dir, delivery.entry, delivery.consumer))
            _audit(config_dir, operation, "event_secret_previous_removed",
                   {"entry": delivery.entry, "consumer": delivery.consumer}, correlation)
    for receive in receives:
        if receive.secrets_env:
            consumer_values[receive.addon][receive.secrets_env] = ";".join(
                sorted(collected[receive.addon])
            )
    # A switched-off add-on keeps its bundle: it loses what the core rendered into it.
    idle_values: dict[str, dict[str, str]] = {}
    idle_prefixes: dict[str, str] = {}
    for found, receive in idle:
        for send in found:
            idle_values.setdefault(send.addon, {}).update({send.url_env: "", send.secret_env: ""})
        if receive is not None:
            idle_values.setdefault(receive.addon, {})
            if receive.secrets_env:
                idle_values[receive.addon][receive.secrets_env] = ""
            idle_prefixes[receive.addon] = receive.secret_env_prefix
    # A core send that does not count empties what the core rendered into its bundle and
    # adds nothing to it: the profile's env file stays as it is while the send is idle.
    for core in core_sends(config_dir, repo_root)[1]:
        bundle = common.parse_env_file(Path(config_dir) / core.env) \
            if (Path(config_dir) / core.env).is_file() else {}
        keys = (core.send.url_env, core.send.secret_env, core.source_env, core.ca_env)
        rendered = {key: "" for key in keys if bundle.get(key)}
        if rendered:
            idle_values.setdefault(core.send.addon, {}).update(rendered)
    for name, values in sorted(idle_values.items()):
        path = _bundle_env(config_dir, name)
        if path.is_file():
            update_env(path, values, drop_prefix=idle_prefixes.get(name))
    changed: list[str] = []
    delivered = {delivery.provider for delivery in deliveries}
    for name, values in sorted(provider_values.items()):
        path = _bundle_env(config_dir, name)
        if _core(name) is not None and name not in delivered:
            # Nobody receives: the profile's env file gets no new key, only what was
            # rendered into it is emptied.
            present = common.parse_env_file(path) if path.is_file() else {}
            values = {key: value for key, value in values.items() if key in present}
        if values and update_env(path, values):
            changed.append(name)
    prefixes = {r.addon: r.secret_env_prefix for r in receives}
    for name, values in sorted(consumer_values.items()):
        if update_env(_bundle_env(config_dir, name), values, drop_prefix=prefixes[name]) \
                and name not in changed:
            changed.append(name)
    for name in changed:
        if name not in starting:
            print(
                f"NOTE: the event delivery of '{name}' changed; it takes effect at its next"
                f" start ({_start_hint(name)})",
                file=sys.stderr,
            )
    return changed


# ── rotate ────────────────────────────────────────────────────────────────────


def rotate(
    config_dir: Path,
    repo_root: Path,
    entry: str,
    consumer: str,
    *,
    overlap_hours: int = DEFAULT_OVERLAP_HOURS,
    now: datetime | None = None,
    correlation: str | None = None,
) -> tuple[Delivery, datetime]:
    """Replace the secret of one delivery. The provider gets only the new one; the
    consumer keeps the old one next to it until the overlap window ends, so events
    signed before the provider restarts still verify. Renders both bundles. Returns the
    delivery and the end of the window. Raises EventsError when there is no such
    delivery or no valid secret to replace."""
    config_dir = Path(config_dir)
    if not 1 <= overlap_hours <= MAX_OVERLAP_HOURS:
        raise EventsError(f"the overlap must be 1 to {MAX_OVERLAP_HOURS} hours")
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    deliveries, _ = plan(config_dir, repo_root)
    found = [d for d in deliveries if d.entry == entry and d.consumer == consumer]
    if not found:
        known = ", ".join(f"{d.entry} -> {d.consumer}" for d in deliveries) or "none"
        raise EventsError(f"no event delivery {entry} -> {consumer} (deliveries: {known})")
    current = read_secret(config_dir, entry, consumer)
    if current is None:
        raise EventsError(
            f"{secret_ref(entry, consumer)} does not exist yet; 'papaia-ctl start' makes it"
        )
    directory = secret_dir(config_dir, entry, consumer)
    not_after = moment.replace(microsecond=0) + timedelta(hours=overlap_hours)
    common.atomic_write_private(directory / PREVIOUS_FILE, current)
    common.atomic_write_private(directory / PREVIOUS_NOT_AFTER_FILE, _stamp(not_after) + "\n")
    common.atomic_write_private(directory / SECRET_FILE, _new_secret())
    _audit(config_dir, "events-rotate", "event_secret_rotated",
           {"provider": found[0].provider, "entry": entry, "consumer": consumer,
            "previous_not_after": _stamp(not_after)}, correlation)
    render(config_dir, repo_root, operation="events-rotate", correlation=correlation,
           now=moment, starting={found[0].provider, consumer})
    return found[0], not_after


# ── listing ───────────────────────────────────────────────────────────────────


def listing(config_dir: Path, repo_root: Path) -> dict:
    """What is provisioned, read only: one row per delivery and per stored secret no
    delivery uses, with the secret's age and state. Never a secret value."""
    config_dir = Path(config_dir)
    try:
        deliveries, notes, warnings = _plan(config_dir, repo_root)
    except EventsError as exc:
        return {"deliveries": [], "notes": [str(exc)], "problems": [str(exc)]}
    now = time.time()
    rows: list[dict] = []
    problems: list[str] = list(warnings)
    notes = notes + warnings
    for delivery in deliveries:
        path = secret_dir(config_dir, delivery.entry, delivery.consumer) / SECRET_FILE
        try:
            value = read_secret(config_dir, delivery.entry, delivery.consumer)
            state = "ok" if value is not None else "missing"
        except EventsError:
            value, state = None, "invalid"
        age = None
        if value is not None:
            age = max(0, int((now - path.stat().st_mtime) // 86400))
        previous_not_after = None
        try:
            previous = read_previous(config_dir, delivery.entry, delivery.consumer)
            if previous is not None:
                previous_not_after = _stamp(previous[1])
        except EventsError:
            state = "invalid"
        if state != "ok":
            problems.append(
                f"{delivery.entry} -> {delivery.consumer}: secret {state}"
                f" ({secret_ref(delivery.entry, delivery.consumer)}); run"
                f" {_start_hint(delivery.provider)}"
            )
        rows.append({
            "provider": delivery.provider,
            "entry": delivery.entry,
            "events": list(delivery.events),
            "consumer": delivery.consumer,
            "url": delivery.url,
            "secret": secret_ref(delivery.entry, delivery.consumer),
            "secret_age_days": age,
            "previous_not_after": previous_not_after,
            "state": state,
        })
    used = {(d.entry, d.consumer) for d in deliveries}
    for entry, consumer in stored(config_dir):
        if (entry, consumer) in used:
            continue
        rows.append({
            "provider": None, "entry": entry, "events": [], "consumer": consumer,
            "url": None, "secret": secret_ref(entry, consumer), "secret_age_days": None,
            "previous_not_after": None, "state": "stale",
        })
        problems.append(
            f"{entry} -> {consumer}: secret stale (no delivery uses it); the next start"
            " removes it"
        )
    return {"deliveries": rows, "notes": notes, "problems": problems}


def format_listing(doc: dict) -> str:
    rows = doc["deliveries"]
    if not rows:
        lines = ["No event deliveries: no active add-on sends to an active receiver."]
    else:
        lines = []
        for row in rows:
            age = "-" if row["secret_age_days"] is None else f"{row['secret_age_days']} d"
            events = ", ".join(row["events"]) or "-"
            lines.append(
                f"{row['entry']} ({row['provider'] or '?'}) -> {row['consumer']}  "
                f"[{row['state']}]  secret age {age}"
            )
            lines.append(f"    events: {events}")
            lines.append(f"    target: {row['url'] or '-'}")
            lines.append(f"    secret: {row['secret']}")
            if row.get("previous_not_after"):
                lines.append(f"    previous secret accepted until {row['previous_not_after']}")
    lines += [f"NOTE: {note}" for note in doc["notes"]]
    return "\n".join(lines)

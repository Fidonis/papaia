"""Installation settings: contact point, brand, the four-eyes rule and the tools of a new chat
(`papaia-ctl settings`).

The settings are kept in the operator overlay next to the configuration and published in
the platform catalog (`platform/services.json`), which every module reads:

| Key                   | Overlay file                         | Catalog field              |
|-----------------------|--------------------------------------|----------------------------|
| `branding.name`       | `overlay/platform/branding.yaml`     | `branding.name`            |
| `branding.suffix`     | `overlay/platform/branding.yaml`     | `branding.suffix`          |
| `branding.logo`       | `overlay/platform/brand-logo`        | `branding.logo_sha256`     |
| `contact.name`, `.mail`, `.phone` | `overlay/platform/branding.yaml` | `branding.contact` |
| `approvals.four_eyes` | `overlay/platform/approvals.yaml`    | `approvals.four_eyes`      |
| `chat.default_tools`  | `overlay/platform/chat.yaml`         | none (LibreChat at `start`) |
| `memory.*`            | `overlay/platform/memory.yaml`       | none (papaia-memory, live) |
| `work.web_search_default` | `overlay/platform/work.yaml`     | none (workplace at `start`) |
| `models.currency`     | `overlay/platform/models.yaml`   | none (price list of the gateway) |

`approvals.four_eyes` is the only four-eyes setting of the platform (E-18): `on` means an
approval needs a second person, `off` lets the submitter approve with the audit flag
`selbstfreigabe`. The default is `off`; in security profile `kritis` it is always `on`,
and switching it off is refused. It decides the approvals of the modules and every
approval of the host (write pairings, chat opt-ins, data class ceilings, the Paperless gate;
ADR 0042, ADR 0047), whatever data class is concerned, and the decisions of papaia-audit
(person queries, the deletion lock, recertification of one's own row, requests about a
person without an account), which reads it from service/approvals.json.

Every value is checked before anything is written. A change is written atomically,
leaves one `papaia.audit/1` row and renders the catalog at once; setting a value that is
already in effect is no change and writes nothing. A change of `approvals.four_eyes` is
the event `four_eyes_changed` with the old and the new value, a refused change in profile
`kritis` is stored with result `denied`; there, setting `on` rewrites a stored `off` (left
from before the profile changed). An unknown security profile stops every command, since
the rule depends on it. `chat.default_tools` and `chat.default_mcp_servers`
(lib/chat_tools.py) are not published in the catalog: the next `start` renders them into
librechat.yaml and recreates LibreChat. A tool server must be one the rendered librechat.yaml
defines; `show` lists those servers with the data class of what they return. Read,
change and write run under a lock (`LOCK_FILE`). The rows
name the setting, never its value (besides the four-eyes values). papaia-ctl acts as the
host account (`sub` `host:<account>`); whoever may run it on the host may change the
settings.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import (
    catalog,
    chat_tools,
    common,
    exposes,
    memory_profile,
    model_prices,
    schema_check,
    work_settings,
)
from . import realm_sync as rs

WRITER = "papaia-ctl/settings"
APPROVALS_OVERLAY = catalog.APPROVALS_OVERLAY
# Held around read, change and write of the overlay, so that two writers at once (the
# manager and a shell) cannot lose a change.
LOCK_FILE = "overlay/platform/.settings.lock"

BRANDING_KEYS = ("branding.name", "branding.suffix")
CONTACT_KEYS = ("contact.name", "contact.mail", "contact.phone")
LOGO_KEY = "branding.logo"
FOUR_EYES_KEY = "approvals.four_eyes"
CHAT_TOOLS_KEY = chat_tools.SETTING_KEY
CHAT_SERVERS_KEY = chat_tools.SERVERS_KEY
CHAT_KEYS = (CHAT_TOOLS_KEY, CHAT_SERVERS_KEY)
MEMORY_KEYS = tuple(f"memory.{name}" for name in memory_profile.DEFAULTS)
WORK_SEARCH_KEY = work_settings.SETTING_KEY
# The currency of the model prices (lib/model_prices.py): a label, nothing is converted.
CURRENCY_KEY = "models.currency"
KEYS = (*BRANDING_KEYS, LOGO_KEY, *CONTACT_KEYS, FOUR_EYES_KEY, *CHAT_KEYS, *MEMORY_KEYS,
        WORK_SEARCH_KEY, CURRENCY_KEY)
UNSET_KEYS = (
    *BRANDING_KEYS, LOGO_KEY, "contact", "contact.mail", "contact.phone", *CHAT_KEYS, *MEMORY_KEYS,
    WORK_SEARCH_KEY, CURRENCY_KEY,
)

# Limits of the Branding definition of platform-services.v1.
LENGTHS = {"branding.name": 60, "branding.suffix": 60, "contact.name": 120}
MAIL_MAX = 254
MAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
PHONE_RE = re.compile(r"\+?[0-9 ()/-]{3,40}")
# A refused change of the four-eyes rule (the value asked for is not allowed here).
REFUSED_CODE = "PK-INPUT-001"


class SettingsError(Exception):
    """The request is invalid; nothing was changed (exit 2)."""


class RefusedError(SettingsError):
    """The request is well formed but not allowed here; it was audited (exit 1)."""


@dataclass(frozen=True)
class Outcome:
    changed: bool
    # True/False: the catalog was (not) rewritten; None: the installation has no catalog.
    catalog_written: bool | None = None
    # The setting is not in the catalog and takes effect at the next `start`.
    at_start: bool = False
    # The setting is not in the catalog and counts already.
    at_once: bool = False
    # Something the operator should know about the value now stored.
    note: str | None = None


# ─────────────────────────────────────────────────────────────────────────
# reading
# ─────────────────────────────────────────────────────────────────────────


def _profile(config_dir: Path) -> str:
    """The security profile; SettingsError for an unknown one (nothing is shown or changed
    from a profile that cannot be read)."""
    try:
        return catalog.profile_name(common.parse_env_file(config_dir / ".env"))
    except catalog.CatalogError as exc:
        raise SettingsError(f"{exc}; fix the root .env first") from None


def show(config_dir: Path, repo_root: Path | None = None) -> dict:
    """The settings in effect, as the catalog publishes them. With `repo_root` the chat's
    tool servers are listed as well (`chat.available_mcp_servers`; None while LibreChat's
    configuration was never rendered)."""
    try:
        branding = catalog.current_branding(config_dir)
        stored = catalog.stored_four_eyes(config_dir)
        tools = chat_tools.stored(config_dir)
        servers = chat_tools.stored_servers(config_dir)
        available = (
            None if repo_root is None else chat_tools.available_servers(config_dir, repo_root)
        )
        memory = memory_profile.stored_switches(config_dir)
        active = common.parse_env_file(config_dir / ".env").get("COMPOSE_PROFILES", "")
        work_search = work_settings.stored(config_dir)
        currency = model_prices.stored_currency(config_dir)
    except (catalog.CatalogError, chat_tools.ChatToolsError, memory_profile.MemoryProfileError,
            work_settings.WorkSettingsError, model_prices.PriceError) as exc:
        raise SettingsError(str(exc)) from None
    profile = _profile(config_dir)
    contact = branding.pop("contact", None)
    return {
        "security_profile": profile,
        "branding": branding,
        "contact": contact,
        "approvals": {
            "four_eyes": catalog.four_eyes_in_effect(profile, stored),
            "fixed": profile == catalog.FOUR_EYES_FIXED_PROFILE,
        },
        "chat": {
            "default_tools": chat_tools.default_tools(config_dir) if tools is None else tools,
            "default": tools is None,
            "web_search_by_default": chat_tools.web_search_by_default(config_dir),
            "default_mcp_servers": servers or [],
            "servers_default": servers is None,
            "available_mcp_servers": None if available is None else [
                {"name": a.name, "title": a.title, "data_class": a.data_class,
                 "described": a.described}
                for a in available
            ],
        },
        "memory": {
            "installed": memory_profile.PROFILE in {p.strip() for p in active.split(",")},
            **{name: memory_profile.shown(value) for name, value in memory.items()},
        },
        "work": {
            "web_search_default": work_search or work_settings.default(config_dir),
            "default": work_search is None,
        },
        "models": {
            "currency": currency or model_prices.DEFAULT_CURRENCY,
            "default": currency is None,
        },
    }


def format_table(shown: dict) -> str:
    branding, contact = shown["branding"], shown["contact"] or {}
    four_eyes = shown["approvals"]["four_eyes"]
    if shown["approvals"]["fixed"]:
        four_eyes += f" (fixed by security profile {shown['security_profile']})"
    rows = [
        ("security_profile", shown["security_profile"]),
        ("branding.name", branding["name"]),
        ("branding.suffix", branding.get("suffix", "not set")),
        ("branding.logo", f"sha256:{branding['logo_sha256']}" if "logo_sha256" in branding
         else "not set"),
        ("contact", "not set" if not contact else contact["name"]),
        ("contact.mail", contact.get("mail", "not set")),
        ("contact.phone", contact.get("phone", "not set")),
        (FOUR_EYES_KEY, four_eyes),
        (CHAT_TOOLS_KEY, _tools_text(shown["chat"])),
        (CHAT_SERVERS_KEY, _servers_text(shown["chat"])),
        *((key, shown["memory"][key.split(".", 1)[1]]) for key in MEMORY_KEYS),
        (WORK_SEARCH_KEY, shown["work"]["web_search_default"]
         + (" (default)" if shown["work"]["default"] else "")),
        (CURRENCY_KEY, shown["models"]["currency"]
         + (" (default)" if shown["models"]["default"] else "")),
    ]
    width = max(len(key) for key, _ in rows)
    return "\n".join(f"{key.ljust(width)}  {value}" for key, value in rows)


def _tools_text(chat: dict) -> str:
    text = ",".join(chat["default_tools"]) or chat_tools.NONE
    if chat["web_search_by_default"]:
        return f"{text} (default)" if chat["default"] else text
    if chat["default"]:
        return f"{text} (default; no web search in this security profile)"
    if "webSearch" in chat["default_tools"]:
        return f"{text} (set; web search despite the security profile)"
    return text


def _servers_text(chat: dict) -> str:
    text = ",".join(chat["default_mcp_servers"]) or chat_tools.NONE
    return f"{text} (default)" if chat["servers_default"] else text


# ─────────────────────────────────────────────────────────────────────────
# checks
# ─────────────────────────────────────────────────────────────────────────


def _text(key: str, value: str) -> str:
    limit = LENGTHS[key]
    if not 1 <= len(value) <= limit:
        raise SettingsError(f"{key} must be 1 to {limit} characters long")
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        raise SettingsError(f"{key} must not contain a control character")
    if value != value.strip():
        raise SettingsError(f"{key} must not start or end with a space")
    return value


def _check(key: str, value: str) -> str:
    if type(value) is not str:
        raise SettingsError(f"{key}: the value must be a text")
    if key in LENGTHS:
        return _text(key, value)
    if key == "contact.mail":
        if len(value) > MAIL_MAX or not MAIL_RE.fullmatch(value):
            raise SettingsError("contact.mail must be a mail address such as it@example.org")
        return value
    if key == "contact.phone":
        if not PHONE_RE.fullmatch(value):
            raise SettingsError(
                "contact.phone must be a phone number of 3 to 40 digits, spaces and ()/-, "
                "optionally starting with +"
            )
        return value
    if key == FOUR_EYES_KEY:
        if value not in catalog.FOUR_EYES_VALUES:
            raise SettingsError(f"{FOUR_EYES_KEY} must be on or off")
        return value
    raise SettingsError(f"unknown setting {key!r}; known: {', '.join(KEYS)}")


def _read_logo(raw: str) -> bytes:
    path = Path(raw)
    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as fh:
            data = fh.read(catalog.MAX_BYTES + 1)
    except OSError:
        raise SettingsError(f"{LOGO_KEY}: {raw} is not a readable file") from None
    problem = catalog.logo_problem(data)
    if problem is not None:
        raise SettingsError(f"{LOGO_KEY}: {problem}")
    return data


def _check_branding(overlay: dict) -> None:
    """The whole overlay against the kit schema, as the catalog render checks it."""
    try:
        schema_check.validate(
            {"name": catalog.DEFAULT_BRAND_NAME, **overlay},
            exposes.load_schema(exposes.SERVICES_SCHEMA),
            "#/$defs/Branding",
        )
    except schema_check.SchemaError as exc:
        raise SettingsError(f"branding: {exc}") from None


# ─────────────────────────────────────────────────────────────────────────
# writing
# ─────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _locked(config_dir: Path):
    path = config_dir / LOCK_FILE
    common.ensure_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _write(path: Path, data: bytes) -> None:
    common.ensure_dir(path.parent)
    catalog._write(path, data)


def _remove(path: Path) -> None:
    path.unlink(missing_ok=True)


def _audit_log(config_dir: Path) -> rs.AuditLog:
    try:
        return rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER)
    except (rs.RealmSyncError, OSError) as exc:
        raise SettingsError(f"the audit outbox cannot be written: {exc}") from None


def _apply(config_dir: Path, change: rs.Change, write, detail: dict | None = None) -> None:
    """Write one change with its audit row; the outbox is opened (and checked) first."""
    with _audit_log(config_dir) as audit:
        try:
            write()
        except OSError:
            audit.write(change, "error", "io", host=True, detail=detail)
            raise
        audit.write(change, "allowed", host=True, detail=detail)


def _render(config_dir: Path, repo_root: Path) -> bool | None:
    """Render the catalog after a change; None when the installation has none yet."""
    written = catalog.render(config_dir, repo_root)
    if catalog.skip_reason(config_dir, repo_root) is not None:
        return None
    return written


def _branding_yaml(overlay: dict) -> bytes:
    return yaml.safe_dump(overlay, allow_unicode=True, sort_keys=False).encode("utf-8")


def _store_branding(config_dir: Path, key: str, overlay: dict, effect: str) -> None:
    path = config_dir / catalog.BRANDING_OVERLAY
    action = "removed" if effect == "delete" else "written"
    change = rs.Change(
        "setting", key, f"{key} {action}",
        "branding_delete" if effect == "delete" else "branding_write", effect=effect,
    )
    if overlay:
        _apply(config_dir, change, lambda: _write(path, _branding_yaml(overlay)))
    else:
        _apply(config_dir, change, lambda: _remove(path))


def _overlay(config_dir: Path) -> dict:
    try:
        return dict(catalog.branding_overlay(config_dir))
    except catalog.CatalogError as exc:
        raise SettingsError(f"{exc}; fix or remove the file first") from None


def _set_four_eyes(config_dir: Path, value: str) -> bool:
    try:
        stored = catalog.stored_four_eyes(config_dir)
    except catalog.CatalogError as exc:
        raise SettingsError(f"{exc}; fix or remove the file first") from None
    profile = _profile(config_dir)
    old = catalog.four_eyes_in_effect(profile, stored)
    detail = {"four_eyes_old": old, "four_eyes_new": value}
    change = rs.Change(
        "setting", FOUR_EYES_KEY, f"four eyes {value}", "four_eyes_set",
        event="four_eyes_changed",
    )
    if profile == catalog.FOUR_EYES_FIXED_PROFILE and value != "on":
        with _audit_log(config_dir) as audit:
            audit.write(change, "denied", REFUSED_CODE, host=True, detail=detail)
        raise RefusedError(
            f"{FOUR_EYES_KEY} stays on: security profile {profile} does not allow switching "
            "the four-eyes rule off"
        )
    if value == old:
        if stored is None or stored == value:
            return False
        # Only in kritis: `on` is in effect, but the file still says off (written before
        # the profile changed). Rewriting it is the remedy doctor names; the row carries
        # the stored value as the old one.
        detail = {"four_eyes_old": stored, "four_eyes_new": value}
    path = config_dir / APPROVALS_OVERLAY
    data = f'four_eyes: "{value}"\n'.encode("ascii")
    _apply(config_dir, change, lambda: _write(path, data), detail)
    _tell_audit_store(config_dir)
    return True


def _tell_audit_store(config_dir: Path) -> None:
    """papaia-audit reads the setting from service/approvals.json at each decision; an
    installation whose audit store was never prepared has no such folder yet, and
    `prepare` writes the file before its first start."""
    from . import audit as audit_store  # the store's files, not the audit rows

    if (audit_store.audit_dir(config_dir) / "service").is_dir():
        audit_store.write_approvals(config_dir)
    _tell_memory(config_dir)


def _tell_memory(config_dir: Path) -> None:
    """papaia-memory reads its switches and the four-eyes setting again when the file is
    replaced; without the profile there is no folder and nothing to write."""
    try:
        memory_profile.write_settings(
            config_dir, four_eyes=not rs.self_approval_allowed(config_dir))
    except memory_profile.MemoryProfileError as exc:
        raise SettingsError(str(exc)) from None


def _set_memory(config_dir: Path, key: str, value: bool | str | int | list[str] | None) -> bool:
    """One setting of the memory; None brings back what a new installation has."""
    name = key.split(".", 1)[1]
    try:
        stored = memory_profile.stored_switches(config_dir)
    except memory_profile.MemoryProfileError as exc:
        raise SettingsError(f"{exc}; fix or remove the file first") from None
    wanted = memory_profile.DEFAULTS[name] if value is None else value
    if stored[name] == wanted:
        return False
    data = yaml.safe_dump({**stored, name: wanted}, sort_keys=True).encode("ascii")
    change = rs.Change("setting", key, f"{key} {memory_profile.shown(wanted)}",
                       "memory_switch_write")
    _apply(config_dir, change, lambda: _write(config_dir / memory_profile.OVERLAY, data))
    _tell_memory(config_dir)
    return True


_CHAT_OPERATIONS = {CHAT_TOOLS_KEY: "chat_tools", CHAT_SERVERS_KEY: "chat_mcp_servers"}


def _store_chat(config_dir: Path, key: str, values: list[str] | None) -> bool:
    """Write (a list) or remove (None) one chat setting; False when nothing changes."""
    try:
        old = (chat_tools.stored if key == CHAT_TOOLS_KEY else chat_tools.stored_servers)(
            config_dir
        )
        data = chat_tools.updated(config_dir, key, values)
    except chat_tools.ChatToolsError as exc:
        raise SettingsError(f"{exc}; fix or remove the file first") from None
    if old == values:
        return False
    path = config_dir / chat_tools.OVERLAY
    operation = _CHAT_OPERATIONS[key]
    if values is None:
        change = rs.Change("setting", key, f"{key} removed", f"{operation}_delete",
                           effect="delete")
    else:
        change = rs.Change("setting", key, f"{key} written", f"{operation}_write")
    _apply(config_dir, change,
           (lambda: _remove(path)) if data is None else (lambda: _write(path, data)))
    return True


def _store_work_search(config_dir: Path, value: str | None) -> bool:
    """Write (on, off) or remove (None) `work.web_search_default`; False when nothing
    changes."""
    try:
        old = work_settings.stored(config_dir)
        data = None if value is None else work_settings.document(value)
    except work_settings.WorkSettingsError as exc:
        raise SettingsError(str(exc)) from None
    if old == value:
        return False
    path = config_dir / work_settings.OVERLAY
    if data is None:
        change = rs.Change("setting", WORK_SEARCH_KEY, f"{WORK_SEARCH_KEY} removed",
                           "work_web_search_delete", effect="delete")
        _apply(config_dir, change, lambda: _remove(path))
    else:
        change = rs.Change("setting", WORK_SEARCH_KEY, f"{WORK_SEARCH_KEY} written",
                           "work_web_search_write")
        _apply(config_dir, change, lambda: _write(path, data))
    return True


def _store_currency(config_dir: Path, value: str | None) -> bool:
    """Write (three upper-case letters) or remove (None) `models.currency`; False when
    nothing changes."""
    if value is not None and not model_prices.is_currency(value):
        raise SettingsError(
            f"{CURRENCY_KEY}: the value must be a currency of three upper-case letters, "
            "for example EUR")
    try:
        old = model_prices.stored_currency(config_dir)
    except model_prices.PriceError as exc:
        raise SettingsError(f"{exc}; fix or remove the file first") from None
    if old == value:
        return False
    path = config_dir / model_prices.CURRENCY_FILE
    if value is None:
        change = rs.Change("setting", CURRENCY_KEY, f"{CURRENCY_KEY} removed",
                           "models_currency_delete", effect="delete")
        _apply(config_dir, change, lambda: _remove(path))
    else:
        change = rs.Change("setting", CURRENCY_KEY, f"{CURRENCY_KEY} written",
                           "models_currency_write")
        _apply(config_dir, change,
               lambda: _write(path, f"currency: {value}\n".encode("ascii")))
    return True


def _chat_values(config_dir: Path, repo_root: Path, key: str, value: str) -> list[str]:
    if key == CHAT_TOOLS_KEY:
        return chat_tools.parse(value)
    # A server stored before stays allowed while its add-on is away, so saving the other
    # servers does not drop it.
    available = chat_tools.available_servers(config_dir, repo_root)
    known = None if available is None else [a.name for a in available]
    if known is not None:
        known += [s for s in chat_tools.stored_servers(config_dir) or [] if s not in known]
    return chat_tools.parse_servers(value, known)


def set_value(config_dir: Path, repo_root: Path, key: str, value: str) -> Outcome:
    """Set one setting. Raises SettingsError for an invalid key or value and RefusedError
    for a change the security profile does not allow; catalog.CatalogError when the
    setting was stored but the catalog could not be rendered."""
    with _locked(config_dir):
        return _set_locked(config_dir, repo_root, key, value)


def _set_locked(config_dir: Path, repo_root: Path, key: str, value: str) -> Outcome:
    if key == LOGO_KEY:
        data = _read_logo(value)
        path = config_dir / catalog.LOGO_OVERLAY
        if path.is_file() and path.read_bytes() == data:
            return Outcome(False)
        change = rs.Change("setting", key, f"{key} written", "branding_write")
        _apply(config_dir, change, lambda: _write(path, data))
        return Outcome(True, _render(config_dir, repo_root))
    if key in CHAT_KEYS:
        if type(value) is not str:
            raise SettingsError(f"{key}: the value must be a text")
        try:
            values = _chat_values(config_dir, repo_root, key, value)
        except chat_tools.ChatToolsError as exc:
            raise SettingsError(str(exc)) from None
        changed = _store_chat(config_dir, key, values)
        note = chat_tools.web_search_notice(config_dir) if key == CHAT_TOOLS_KEY else None
        return Outcome(changed, at_start=True, note=note)
    if key in MEMORY_KEYS:
        try:
            parsed = memory_profile.parse(key.split(".", 1)[1], value)
        except ValueError as exc:
            raise SettingsError(f"{key}: {exc}") from None
        return Outcome(_set_memory(config_dir, key, parsed), at_once=True)
    if key == WORK_SEARCH_KEY:
        return Outcome(_store_work_search(config_dir, value), at_start=True)
    if key == CURRENCY_KEY:
        return Outcome(_store_currency(config_dir, value), at_start=True)
    value = _check(key, value)
    if key == FOUR_EYES_KEY:
        if not _set_four_eyes(config_dir, value):
            return Outcome(False)
        return Outcome(True, _render(config_dir, repo_root))
    overlay = _overlay(config_dir)
    if key in BRANDING_KEYS:
        field = key.split(".", 1)[1]
        if overlay.get(field) == value:
            return Outcome(False)
        overlay[field] = value
    else:
        field = key.split(".", 1)[1]
        contact = dict(overlay.get("contact") or {})
        if field != "name" and "name" not in contact:
            raise SettingsError(f"set contact.name first; {key} belongs to a named contact")
        if contact.get(field) == value:
            return Outcome(False)
        contact[field] = value
        overlay["contact"] = contact
    _check_branding(overlay)
    _store_branding(config_dir, key, overlay, "write")
    return Outcome(True, _render(config_dir, repo_root))


def unset(config_dir: Path, repo_root: Path, key: str) -> Outcome:
    """Remove one setting: the product name, no suffix, no logo, no contact point."""
    with _locked(config_dir):
        return _unset_locked(config_dir, repo_root, key)


def _unset_locked(config_dir: Path, repo_root: Path, key: str) -> Outcome:
    if key == FOUR_EYES_KEY:
        raise SettingsError(f"{FOUR_EYES_KEY} cannot be unset; set it to on or off")
    if key in MEMORY_KEYS:
        return Outcome(_set_memory(config_dir, key, None), at_once=True)
    if key == "contact.name":
        raise SettingsError("contact.name cannot be unset alone; unset contact instead")
    if key not in UNSET_KEYS:
        raise SettingsError(f"unknown setting {key!r}; can be unset: {', '.join(UNSET_KEYS)}")
    if key in CHAT_KEYS:
        return Outcome(_store_chat(config_dir, key, None), at_start=True)
    if key == WORK_SEARCH_KEY:
        return Outcome(_store_work_search(config_dir, None), at_start=True)
    if key == CURRENCY_KEY:
        return Outcome(_store_currency(config_dir, None), at_start=True)
    if key == LOGO_KEY:
        path = config_dir / catalog.LOGO_OVERLAY
        if not (path.exists() or path.is_symlink()):
            return Outcome(False)
        change = rs.Change("setting", key, f"{key} removed", "branding_delete", effect="delete")
        _apply(config_dir, change, lambda: _remove(path))
        return Outcome(True, _render(config_dir, repo_root))
    overlay = _overlay(config_dir)
    if key == "contact":
        if "contact" not in overlay:
            return Outcome(False)
        del overlay["contact"]
    elif key in BRANDING_KEYS:
        field = key.split(".", 1)[1]
        if field not in overlay:
            return Outcome(False)
        del overlay[field]
    else:
        field = key.split(".", 1)[1]
        contact = dict(overlay.get("contact") or {})
        if field not in contact:
            return Outcome(False)
        del contact[field]
        overlay["contact"] = contact
    _check_branding(overlay)
    _store_branding(config_dir, key, overlay, "delete")
    return Outcome(True, _render(config_dir, repo_root))

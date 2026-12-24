"""The setting `work.web_search_default` of the workplace (Fidonis/papaia#925): whether web
search is on in a new conversation. Stored in overlay/platform/work.yaml; while unset it
follows the security profile (standard: on, kritis: off). `start` hands the value in effect
to the workplace as WORK_WEB_SEARCH_DEFAULT (gen_override.generate_web_search_override).
"""

from __future__ import annotations

from pathlib import Path

import yaml

from . import common, security_profile

SETTING_KEY = "work.web_search_default"
OVERLAY = "overlay/platform/work.yaml"
FIELD = "web_search_default"
VALUES = ("on", "off")


class WorkSettingsError(Exception):
    """The value or the stored file is not `on` or `off`."""


def check(value: object) -> str:
    if value not in VALUES:
        raise WorkSettingsError(f"{SETTING_KEY} must be on or off")
    return str(value)


def stored(config_dir: Path) -> str | None:
    """The value the operator chose, or None while the security profile decides."""
    path = config_dir / OVERLAY
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise WorkSettingsError(f"{OVERLAY} cannot be read: {exc}") from None
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) - {FIELD}:
        raise WorkSettingsError(f"{OVERLAY}: only {FIELD} may be set")
    if FIELD not in data:
        return None
    if isinstance(data[FIELD], bool):  # YAML reads an unquoted on/off as a boolean
        raise WorkSettingsError(f'{OVERLAY}: {FIELD} must be the quoted text "on" or "off"')
    return check(data[FIELD])


def default(config_dir: Path) -> str:
    """The value while the operator chose none. An unknown security profile reads as off:
    the render and `settings` report the value itself."""
    try:
        profile = security_profile.load(common.parse_env_file(config_dir / ".env"))
    except security_profile.ProfileError:
        return "off"
    return "on" if profile.work_web_search_default else "off"


def in_effect(config_dir: Path) -> str:
    chosen = stored(config_dir)
    return default(config_dir) if chosen is None else chosen


def document(value: str) -> bytes:
    """The overlay file holding `value`."""
    return f'{FIELD}: "{check(value)}"\n'.encode("ascii")

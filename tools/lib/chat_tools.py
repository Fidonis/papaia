"""The tools a new chat in LibreChat starts with: the installation setting `chat.default_tools`.

LibreChat switches a tool on in every new chat of a model spec when the spec carries the
tool's flag (`webSearch: true`, ...). Without the flags a user has to tick each tool in each
new chat, and a question that needs one is answered without it. The render gives every spec
of the merged librechat.yaml the tools of this setting, unless the spec sets the flag itself
(`webSearch: false` in the overlay keeps web search off for that spec).

The setting is kept in `overlay/platform/chat.yaml` (`default_tools: [...]`) and changed with
`papaia-ctl settings set|unset chat.default_tools` (lib/settings.py), which the manager's
Installation tab calls. Without the file the default applies, so an installation gets it
without a step. A tool whose service is a profile of its own (web search) is only set while
that profile is on for the installation: it would fail in every chat it is preselected in.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from . import common

SETTING_KEY = "chat.default_tools"
OVERLAY = "overlay/platform/chat.yaml"
FIELD = "default_tools"
DEFAULT = ("webSearch", "fileSearch")
# The tool flags of a LibreChat 0.8 model spec.
FLAGS = ("webSearch", "fileSearch", "executeCode", "memory", "artifacts")
NONE = "none"
# A tool whose service is a profile of its own; the others are part of LibreChat itself
# (file search runs on its RAG API, which the `librechat` profile brings up).
PROFILES = {"webSearch": "librechat-websearch"}


class ChatToolsError(Exception):
    """The value or the stored file is not a list of known tools."""


def _checked(tools: list) -> list[str]:
    if not all(isinstance(t, str) for t in tools):
        raise ChatToolsError(f"{SETTING_KEY}: every tool must be a name")
    unknown = [t for t in tools if t not in FLAGS]
    if unknown:
        raise ChatToolsError(
            f"{SETTING_KEY}: unknown tool(s) {', '.join(unknown)} "
            f"(known: {', '.join(FLAGS)}, or {NONE})"
        )
    # Each tool once, in the order given.
    return list(dict.fromkeys(tools))


def parse(value: str) -> list[str]:
    """The tools of a command-line value: a comma-separated list, or `none`."""
    if value.strip().lower() == NONE:
        return []
    tools = [t.strip() for t in value.split(",") if t.strip()]
    if not tools:
        raise ChatToolsError(f"{SETTING_KEY}: name at least one tool, or {NONE}")
    return _checked(tools)


def stored(config_dir: Path) -> list[str] | None:
    """The tools the operator chose, or None while the default applies."""
    path = config_dir / OVERLAY
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ChatToolsError(f"{OVERLAY} cannot be read: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get(FIELD), list):
        raise ChatToolsError(f"{OVERLAY}: {FIELD} must be a list of tools")
    return _checked(data[FIELD])


def in_effect(config_dir: Path) -> list[str]:
    chosen = stored(config_dir)
    return list(DEFAULT) if chosen is None else chosen


def dump(tools: list[str]) -> bytes:
    return yaml.safe_dump({FIELD: tools}, sort_keys=False).encode("utf-8")


def for_specs(config_dir: Path) -> list[str]:
    """The tools in effect whose service the installation runs."""
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    return [t for t in in_effect(config_dir) if PROFILES.get(t, "librechat") in profiles]


def apply(merged: object, tools: list[str]) -> object:
    """Every model spec with the tools it does not set itself. A spec that sets a flag keeps
    it, `false` included; a file without model specs stays as it is."""
    if not tools or not isinstance(merged, dict):
        return merged
    specs = merged.get("modelSpecs")
    items = specs.get("list") if isinstance(specs, dict) else None
    if not isinstance(items, list):
        return merged
    for spec in items:
        if isinstance(spec, dict):
            for tool in tools:
                spec.setdefault(tool, True)
    return merged

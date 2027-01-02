"""Presets for the workplace: `$PAPAIA_CONFIG_DIR/platform/presets.json`.

A preset is a ready-made assistant: instructions, a selection of tools and a model. Two
sources carry them, both checked against the same schema
(tools/schemas/presets.v1.schema.json):

- an add-on declares them in its manifest under `work.presets` (contract generation 31),
  one `{id, title, file}` per preset; the file (inside the add-on directory) holds the rest;
- the operator places one preset per file in `$PAPAIA_CONFIG_DIR/overlay/platform/presets/`.

`tools` are ids of catalog entries of kind `mcp`, the entries the workplace takes as tool
servers. `addon install` and `addon upgrade` refuse an add-on whose presets do not pass
(`install_faults`). The render never fails over a preset, because `start`, `upgrade` and
`addon uninstall` run it: it leaves the preset out with a warning, for the faults of a
file and for a tool that no installed add-on and no active core profile declares, and the
preset returns once that is mended. `presets.json` is written like the catalog, atomically
and with an audit row, and only once an installation has a preset.
"""

from __future__ import annotations

import json
import logging
import stat
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml

from . import catalog, common, deployment, schema_check

logger = logging.getLogger(__name__)

PRESETS_FILE = "presets.json"
SCHEMA_FILE = Path(__file__).resolve().parents[1] / "schemas" / "presets.v1.schema.json"
SCHEMA_VERSION = 1
OPERATOR_DIR = "overlay/platform/presets"
OPERATOR_PREFIX = "operator."  # reserved for the operator's presets
MAX_PRESETS = 200
MAX_BYTES = 1024 * 1024  # of presets.json
MAX_SOURCE_BYTES = 256 * 1024  # of one preset file

# What the file of an add-on preset holds; `id` and `title` stand in the manifest.
_ADDON_FILE_KEYS = frozenset(
    {"version", "description", "instructions", "tools", "model", "roles", "examples"}
)
_OPERATOR_FILE_KEYS = _ADDON_FILE_KEYS | {"id", "title"}
_MANIFEST_ENTRY_KEYS = frozenset({"id", "title", "file"})
_ORDER = (
    "id", "version", "source", "title", "description", "instructions", "tools", "model",
    "roles", "examples",
)


@dataclass(frozen=True)
class Preset:
    document: dict  # as rendered
    origin: str  # who declares it, for messages

    @property
    def id(self) -> str:
        return self.document["id"]

    @property
    def tools(self) -> list[str]:
        return self.document["tools"]


@dataclass(frozen=True)
class Fault:
    message: str
    operator: bool = False  # a file of the operator, not of an add-on
    addon: str | None = None


@dataclass(frozen=True)
class _Addon:
    name: str
    path: Path
    manifest: dict


class _Invalid(Exception):
    """One preset, or one declaration, that does not pass; the message names the reason."""


# ─────────────────────────────────────────────────────────────────────────
# sources
# ─────────────────────────────────────────────────────────────────────────


class _Loader(yaml.SafeLoader):
    """No aliases: a few of them grow to gigabytes once the value is checked."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise _Invalid("YAML aliases are not allowed")
        return super().compose_node(parent, index)


def _read(path: Path) -> dict:
    try:
        found = path.stat()
        if not stat.S_ISREG(found.st_mode):  # reading a FIFO never ends
            raise _Invalid("not a regular file")
        if found.st_size > MAX_SOURCE_BYTES:
            raise _Invalid(f"larger than {MAX_SOURCE_BYTES} bytes")
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    except _Invalid:
        raise
    # A tagged value makes the constructors raise whatever the conversion raises
    # (KeyError, IndexError, AttributeError), not only YAMLError.
    except Exception as exc:
        raise _Invalid(f"cannot be read: {exc}") from None
    if not isinstance(doc, dict):
        raise _Invalid("must be a mapping")
    return doc


def _preset(data: dict, allowed: frozenset[str], source: dict, extra: dict, origin: str) -> Preset:
    """The rendered form of one preset file (`data`), checked against the schema.
    `extra` holds what the manifest says instead of the file."""
    unknown = sorted(str(key) for key in set(data) - allowed)
    if unknown:
        raise _Invalid(f"unknown field(s): {', '.join(unknown)}")
    doc = {key: value for key, value in {**data, **extra}.items() if value is not None}
    doc["source"] = source
    doc.setdefault("tools", [])
    for key in ("roles", "examples"):
        if doc.get(key) in ([], {}):
            del doc[key]
    try:
        schema_check.validate(doc, _schema(), "#/$defs/Preset")
        json.dumps(doc, ensure_ascii=False).encode("utf-8")
    except schema_check.SchemaError as exc:
        hint = " (put the number in quotes)" if exc.path == "/version" else ""
        raise _Invalid(f"{exc.path.lstrip('/') or 'preset'}: {exc.reason}{hint}") from None
    # Half of a surrogate pair, or lists nested too deeply.
    except (TypeError, ValueError, RecursionError) as exc:
        raise _Invalid(f"holds a value that has no JSON form: {exc}") from None
    return Preset({key: doc[key] for key in _ORDER if key in doc}, origin)


@cache
def _schema() -> dict:
    return json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))


def _inside(addon_path: Path, reference: object) -> Path:
    """The file `reference` names, which must lie inside the add-on directory (also
    after its symbolic links are followed)."""
    if not isinstance(reference, str) or not reference or Path(reference).is_absolute():
        raise _Invalid("'file' must be a path relative to the add-on directory")
    try:
        root = addon_path.resolve()
        path = common.resolve_no_loop(root / reference)
        if not path.is_relative_to(root):
            raise _Invalid(f"'file' leaves the add-on directory: {reference}")
        if not path.is_file():
            raise _Invalid(f"file not found: {reference}")
    except (OSError, ValueError, RuntimeError) as exc:  # a NUL, a loop of links
        raise _Invalid(f"'file' cannot be followed: {exc}") from None
    return path


def from_manifest(name: str, addon_path: Path, manifest: dict) -> tuple[list[Preset], list[Fault]]:
    """The presets add-on `name` declares under `work.presets`, and what does not pass.
    The other keys of `work:` are the workplace's own."""
    work = manifest.get("work")
    if work is None:
        return [], []
    where = f"add-on '{name}'"
    if not isinstance(work, dict):
        return [], [Fault(f"{where}: work: must be a mapping", addon=name)]
    entries = work.get("presets")
    if entries is None:
        return [], []
    if not isinstance(entries, list):
        return [], [Fault(f"{where}: work.presets: must be a list", addon=name)]
    if len(entries) > MAX_PRESETS:  # before any file is read
        return [], [
            Fault(f"{where}: work.presets: more than {MAX_PRESETS} entries", addon=name)
        ]
    presets: list[Preset] = []
    faults: list[Fault] = []
    for index, entry in enumerate(entries):
        origin = f"{where}: work.presets[{index}]"
        try:
            if (
                not isinstance(entry, dict)
                or set(entry) != _MANIFEST_ENTRY_KEYS
                or not isinstance(entry["file"], str)
            ):
                raise _Invalid("must hold exactly id, title and file (a path)")
            origin = f"{where}: {entry['file']}"
            data = _read(_inside(addon_path, entry["file"]))
            preset = _preset(
                data,
                _ADDON_FILE_KEYS,
                {"type": "addon", "name": name},
                {"id": entry["id"], "title": entry["title"]},
                origin,
            )
            if preset.id.startswith(OPERATOR_PREFIX):
                raise _Invalid(f"id: '{OPERATOR_PREFIX}' is reserved for the operator")
            presets.append(preset)
        except _Invalid as exc:
            faults.append(Fault(f"{origin}: {exc}", addon=name))
    return presets, faults


def from_operator(config_dir: Path) -> tuple[list[Preset], list[Fault]]:
    """The presets of the operator, one per `*.yaml` file of OPERATOR_DIR, in the order of
    the file names, and what does not pass."""
    directory = config_dir / OPERATOR_DIR
    if not directory.is_dir():
        return [], []
    presets: list[Preset] = []
    faults: list[Fault] = []
    try:
        files = sorted(directory.iterdir())
    except OSError as exc:
        return [], [Fault(f"{OPERATOR_DIR}: cannot be read: {exc}", operator=True)]
    for path in files:
        if path.suffix not in (".yaml", ".yml") or path.name.startswith(".") or path.is_dir():
            continue
        origin = f"{OPERATOR_DIR}/{path.name}"
        try:
            preset = _preset(
                _read(path), _OPERATOR_FILE_KEYS, {"type": "operator"}, {}, origin
            )
            if not preset.id.startswith(OPERATOR_PREFIX):
                raise _Invalid(f"id: must start with '{OPERATOR_PREFIX}'")
            presets.append(preset)
        except _Invalid as exc:
            faults.append(Fault(f"{origin}: {exc}", operator=True))
    return presets, faults


# ─────────────────────────────────────────────────────────────────────────
# the installation
# ─────────────────────────────────────────────────────────────────────────


def _installed(deployed: dict, repo_root: Path) -> list[_Addon]:
    """The active add-ons whose manifest can be read (the catalog and `addon check` name
    one that cannot)."""
    found = []
    for entry in deployment.active_addons(deployed):
        name = entry.get("name")
        if not name or not entry.get("path"):
            continue
        path = deployment.resolve_addon_path(entry, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        if isinstance(manifest, dict):
            found.append(_Addon(str(name), path, manifest))
    return found


def _tool_ids(section: object) -> set[str]:
    """The ids of the MCP entries of one `exposes:` section."""
    if not isinstance(section, list):
        return set()
    return {
        entry["id"] for entry in section
        if isinstance(entry, dict) and entry.get("kind") == "mcp"
        and isinstance(entry.get("id"), str)
    }


def _core_tools(repo_root: Path) -> dict[str, str]:
    """{tool id: profile} of every MCP entry a core profile of this checkout declares."""
    return {
        tool: source.provider.removeprefix("core:")
        for source in catalog.repository_sources(repo_root)
        for tool in _tool_ids(source.section)
    }


def _active_profiles(config_dir: Path) -> set[str]:
    """As the catalog reads them, so a preset shows exactly when its core entry is listed."""
    return catalog._profiles(common.parse_env_file(config_dir / ".env"))


def _document(presets: list[Preset]) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "presets": [p.document for p in sorted(presets, key=lambda p: p.id)],
    }


def _serialize(presets: list[Preset]) -> bytes:
    return (json.dumps(_document(presets), indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _fits(presets: list[Preset]) -> bool:
    return len(presets) <= MAX_PRESETS and len(_serialize(presets)) <= MAX_BYTES


def install_faults(
    config_dir: Path,
    repo_root: Path,
    name: str,
    addon_path: Path,
    manifest: dict,
    deployed: dict,
) -> tuple[list[str], list[str]]:
    """Why add-on `name` must not be installed with the presets it declares (faults), and
    what the operator should know (notes). Ids are unique across the installation, `tools`
    name MCP entries of this add-on, of an installed one or of a core profile. The
    version `name` has in `deployed` is left out of the comparison."""
    own, faults = from_manifest(name, addon_path, manifest)
    messages = [fault.message for fault in faults]
    if not own:
        return messages, []
    others = [a for a in _installed(deployed, repo_root) if a.name != name]
    registered, _ = from_operator(config_dir)
    for addon in others:
        registered += from_manifest(addon.name, addon.path, addon.manifest)[0]
    taken: dict[str, str] = {}
    for preset in registered:
        taken.setdefault(preset.id, preset.origin)

    core = _core_tools(repo_root)
    declared = set(core) | _tool_ids(manifest.get("exposes"))
    for addon in others:
        declared |= _tool_ids(addon.manifest.get("exposes"))
    profiles = _active_profiles(config_dir)
    notes: list[str] = []
    for preset in own:
        if preset.id in taken:
            messages.append(
                f"{preset.origin}: id '{preset.id}' is already used by {taken[preset.id]}"
            )
        taken.setdefault(preset.id, preset.origin)
        for tool in preset.tools:
            if tool not in declared:
                messages.append(
                    f"{preset.origin}: tool '{tool}' is no MCP entry of this add-on, of an "
                    "installed add-on or of a core profile"
                )
            elif tool in core and core[tool] not in profiles:
                notes.append(
                    f"preset '{preset.id}' stays hidden until the profile '{core[tool]}' is "
                    f"on: it uses the tool '{tool}'"
                )
    if not messages and not _fits([*{p.id: p for p in [*registered, *own]}.values()]):
        messages.append(
            f"add-on '{name}': the installation would hold more than {MAX_PRESETS} presets "
            f"or more than {MAX_BYTES} bytes of them"
        )
    return messages, notes


def collect(config_dir: Path, repo_root: Path) -> tuple[list[Preset], list[Fault]]:
    """The presets the installation offers now, and every one left out with its reason.
    Where two have one id, or not all fit, the operator's come first, then those of the
    add-ons in the order they were registered."""
    deployed = deployment.load(config_dir)
    candidates, faults = from_operator(config_dir)
    addons = _installed(deployed, repo_root)
    for addon in addons:
        presets, problems = from_manifest(addon.name, addon.path, addon.manifest)
        candidates += presets
        faults += problems

    core = _core_tools(repo_root)
    profiles = _active_profiles(config_dir)
    declared = {tool for tool, profile in core.items() if profile in profiles}
    for addon in addons:
        declared |= _tool_ids(addon.manifest.get("exposes"))

    kept: dict[str, Preset] = {}
    for preset in candidates:
        source = preset.document["source"]
        where = {"operator": source["type"] == "operator", "addon": source.get("name")}
        missing = [tool for tool in preset.tools if tool not in declared]
        if preset.id in kept:
            reason = f"id '{preset.id}' is already used by {kept[preset.id].origin}"
        elif missing:
            reason = (
                f"no installed add-on or active core profile declares the MCP entry "
                f"'{missing[0]}'"
            )
        elif not _fits([*kept.values(), preset]):
            reason = f"beyond {MAX_PRESETS} presets or {MAX_BYTES} bytes"
        else:
            kept[preset.id] = preset
            continue
        faults.append(Fault(f"{preset.origin}: {reason}", **where))
    return list(kept.values()), faults


def render(config_dir: Path, repo_root: Path) -> list[Fault]:
    """Write `platform/presets.json` if its content changed, and return what was left out
    (each already logged). An installation that never had a preset gets no file."""
    presets, faults = collect(config_dir, repo_root)
    for fault in faults:
        logger.warning("preset left out: %s", fault.message)
    path = catalog.platform_dir(config_dir, create=False) / PRESETS_FILE
    if not presets and not path.is_file():
        return faults
    data = _serialize(presets)
    if not path.is_file() or path.read_bytes() != data:
        catalog.write_platform_file(
            config_dir, PRESETS_FILE, data,
            f"workplace presets written ({len(presets)} presets)", "presets_write",
        )
    return faults

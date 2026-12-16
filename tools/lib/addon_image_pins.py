"""The images an add-on's `.env` names, when the add-on moves to another version.

An add-on may ship its images as active values of `.env.example`
(`PAPAIA_FLOW_IMAGE=ghcr.io/fidonis/papaia-flow:0.1.0@sha256:...`); `addon install` copies
them into the bundle `.env`, where values are sticky. The compose file reads
`image: ${PAPAIA_FLOW_IMAGE:-...}`, so without this module an upgrade would put the new
compose file in place and go on with the images of the old version.

The rule (ADR 0008, amendment 2):

- A value that still is what an installed version shipped follows the new version: it
  becomes the value of the new `.env.example`, or is removed when that does not set the key,
  so that the default of the compose file applies.
- Any other value was set by the operator. It stays, and a warning names it.
- Nothing but image references: a key counts when a compose file of the two versions takes a
  whole image from it, or when a version ships a reference with a digest for it.

Pure functions of the files on disk; only `apply` writes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import common

# Key of the entry's `previous` that keeps what `addon rollback` puts back.
RECORD_KEY = "image_pins"

# `${KEY}`, `${KEY:-default}` (with at most one variable level in the default) or `$KEY`, and
# nothing before or after it.
_NESTED = r"[^{}]*(?:\{[^{}]*\}[^{}]*)*"
_WHOLE_VARIABLE = re.compile(r"\A\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?([-+?])(" + _NESTED + r"))?\}"
                             r"|([A-Za-z_][A-Za-z0-9_]*))\Z")
_BY_DIGEST = re.compile(r"\A[^\s@]+@sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class Change:
    """One key of the bundle `.env` and what it becomes; None: not set."""

    key: str
    old: str | None
    new: str | None


@dataclass(frozen=True)
class Kept:
    """A value the operator set, and the one that applies without it, if it is known."""

    key: str
    value: str
    default: str | None


@dataclass(frozen=True)
class Pins:
    changes: tuple[Change, ...] = ()
    kept: tuple[Kept, ...] = ()
    # Image keys the new version ships and the bundle lacks: the upgrade seeds them.
    added: tuple[Change, ...] = ()

    @property
    def keys(self) -> set[str]:
        return {c.key for c in self.changes} | {k.key for k in self.kept}

    def values(self) -> dict[str, str | None]:
        """What `apply` writes, for the listing of the images before it."""
        return {c.key: c.new for c in self.changes}


@dataclass(frozen=True)
class _Version:
    shipped: Mapping[str, str]  # the active values of .env.example
    variables: Mapping[str, str | None]  # whole-image variables of the compose file: default

    def default(self, key: str) -> str | None:
        return self.shipped.get(key) or self.variables.get(key)

    def image_keys(self) -> list[str]:
        by_digest = [k for k, v in self.shipped.items() if _BY_DIGEST.match(v)]
        return list(dict.fromkeys([*self.variables, *by_digest]))


def _image_variables(compose: Path) -> dict[str, str | None]:
    """The variables a compose file takes a whole image from, with their default. A file that
    cannot be read names none: whatever runs it next says what is wrong with it."""
    try:
        doc = yaml.safe_load(compose.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    found: dict[str, str | None] = {}
    for service in services.values() if isinstance(services, dict) else ():
        image = service.get("image") if isinstance(service, dict) else None
        match = _WHOLE_VARIABLE.match(image.strip()) if isinstance(image, str) else None
        if match is None:
            continue
        operator, text = match[2], match[3] or ""
        default = text if operator == "-" and text and "$" not in text else None
        key = match[1] or match[4]
        found[key] = found.get(key) or default
    return found


def _version(path: Path | None) -> _Version:
    if path is None or not path.is_dir():
        return _Version({}, {})
    return _Version(common.parse_env_file(path / ".env.example"),
                    _image_variables(path / "docker-compose.yml"))


def plan(
    current_path: Path, new_path: Path, bundle: Mapping[str, str], previous_path: Path | None = None
) -> Pins:
    """What moving from `current_path` to `new_path` does to the image values of `bundle`.

    `previous_path` is the version before the current one: an upgrade by a core without this
    rule left its values in place, and they are no choice of the operator either."""
    current, new, previous = _version(current_path), _version(new_path), _version(previous_path)
    changes: list[Change] = []
    kept: list[Kept] = []
    added: list[Change] = []
    for key in dict.fromkeys([*current.image_keys(), *new.image_keys()]):
        have, want = bundle.get(key), new.shipped.get(key)
        if have is None:
            if want:
                added.append(Change(key, None, want))
            continue
        # An empty value leaves the image to the default of the compose file.
        if not have or have == want:
            continue
        if have in {v.default(key) for v in (current, previous)}:
            if want is not None or have != new.default(key):
                changes.append(Change(key, have, want))
        elif have != new.default(key) and (key in new.shipped or key in new.variables):
            kept.append(Kept(key, have, new.default(key)))
    return Pins(tuple(changes), tuple(kept), tuple(added))


def record(pins: Pins) -> dict[str, dict[str, str]]:
    """What `previous` keeps of an upgrade, per key the value before and after it; a side
    that is absent was not set."""
    return {
        c.key: {side: value for side, value in (("from", c.old), ("to", c.new)) if value}
        for c in (*pins.changes, *pins.added)
    }


def plan_back(recorded: object, bundle: Mapping[str, str]) -> Pins | None:
    """What `addon rollback` does to the image values: the recorded ones go back to what they
    were before the upgrade, unless the operator changed them since. None without a record."""
    if not isinstance(recorded, dict):
        return None
    changes: list[Change] = []
    kept: list[Kept] = []
    for key, sides in recorded.items():
        sides = sides if isinstance(sides, dict) else {}
        have, before, after = bundle.get(key) or None, sides.get("from"), sides.get("to")
        if have == before:
            continue
        if have == after:
            changes.append(Change(key, have, before))
        elif have is not None:
            kept.append(Kept(key, have, before))
    return Pins(tuple(changes), tuple(kept))


def edited(text: str, values: Mapping[str, str | None]) -> str:
    """`text` of a `.env` with `values`: an existing line is replaced or, for None, dropped;
    a key without a line is added at the end."""
    left = dict(values)
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        key = stripped.partition("=")[0].strip()
        if stripped.startswith("#") or "=" not in stripped or key not in values:
            lines.append(raw)
            continue
        left.pop(key, None)
        if values[key] is not None:
            lines.append(f"{key}={values[key]}")
    lines += [f"{key}={value}" for key, value in left.items() if value is not None]
    return "".join(f"{line}\n" for line in lines)


def apply(env_file: Path, pins: Pins) -> None:
    """Write the changes into the bundle `.env`; without one the file stays untouched."""
    if pins.changes:
        common.atomic_write(env_file, edited(env_file.read_text(encoding="utf-8"), pins.values()),
                            mode=common.kept_mode(env_file))


def describe(changes: Iterable[Change]) -> list[str]:
    """One line per change, for the operator."""
    return [
        f"{c.key}: {c.old or 'not set'} -> "
        + (c.new or "not set, the default of the compose file applies")
        for c in changes
    ]


def kept_warning(pin: Kept, env_file: Path, version: str | None) -> str:
    """For `addon upgrade` and `addon install --path`."""
    what = f"version {version}" if version else "the new version"
    shipped = f"{what} ships {pin.default}" if pin.default else f"{what} names no default"
    return (
        f"{pin.key} in {env_file} is not a value the installed version shipped, so it stays:"
        f" {pin.value}. The containers run that image; {shipped}. If nobody set it on purpose,"
        " remove the line before the upgrade, or afterwards and run 'papaia-ctl addon start'."
    )


def to_json(pins: Pins, env_file: Path, version: str | None) -> dict:
    """`image_pins` of `addon upgrade --dry-run --json`. Nothing here blocks an upgrade:
    `message` is there for the shape the other checks of the plan have, always null."""
    return {
        "replaced": [{"key": c.key, "from": c.old, "to": c.new}
                     for c in pins.changes if c.new is not None],
        "removed": [{"key": c.key, "from": c.old} for c in pins.changes if c.new is None],
        "kept": [{"key": k.key, "value": k.value, "default": k.default} for k in pins.kept],
        "message": None,
        "warnings": [kept_warning(k, env_file, version) for k in pins.kept],
    }


def kept_back_warning(pin: Kept, env_file: Path) -> str:
    """For `addon rollback`."""
    before = f"it was {pin.default} before the upgrade" if pin.default else (
        "it was not set before the upgrade")
    return (
        f"{pin.key} in {env_file} was changed after the upgrade, so it stays: {pin.value};"
        f" {before}."
    )

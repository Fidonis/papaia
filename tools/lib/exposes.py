"""The manifest section `exposes:` (contract generation 7, kit schema `exposes.v1`).

An add-on declares each surface it offers in `exposes:` of its papaia-app.yaml; a core
profile declares the same list in `exposes.yaml` next to its compose file. Every
section is checked against the kit schema vendored under tools/schemas/kit before the
core uses it: when an add-on is checked, installed, started or upgraded, and on every
catalog render. A section that does not pass is refused with the field and the reason.

Besides the schema, the checks the schema cannot express on one section: every `id`
is unique within the section (the catalog render checks uniqueness across the
installation) and `resource.id_field` names a property of the operation's
`input_schema`.

A widget the schema accepts can still be one a start page must not offer
(`widget_faults`). That does not refuse the section: releases before the core
rendered widgets accepted any that passed the schema, and a fault of one widget must
not stop an installation that already runs the add-on. The catalog leaves the widget
out with a warning; `addon install` and `addon upgrade` refuse a new version with it.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

from . import names_supplement, schema_check

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas" / "kit"
EXPOSES_SCHEMA = "exposes.v1.schema.json"
SERVICES_SCHEMA = "platform-services.v1.schema.json"
GROUPS_SCHEMA = "platform-groups.v1.schema.json"


class ExposesError(ValueError):
    """A section that is refused; the message names the owner, the field and the reason."""


@cache
def load_schema(name: str) -> dict:
    schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    if name == EXPOSES_SCHEMA:
        return names_supplement.extend_exposes_schema(schema)
    return schema


def check(section: object, where: str) -> None:
    """Refuse an `exposes:` section of `where` (add-on name or `core:<profile>`) that does
    not satisfy the kit schema and the checks beyond it. Raises ExposesError."""
    try:
        schema_check.validate(section, load_schema(EXPOSES_SCHEMA))
    except schema_check.SchemaError as exc:
        raise ExposesError(f"{where}: exposes{exc.path}: {exc.reason}") from None
    assert isinstance(section, list)  # the schema says so
    seen: set[str] = set()
    for index, entry in enumerate(section):
        if entry["id"] in seen:
            raise ExposesError(
                f"{where}: exposes/{index}/id: '{entry['id']}' is declared twice"
            )
        seen.add(entry["id"])
        for number, operation in enumerate(entry.get("operations") or ()):
            field = (operation.get("resource") or {}).get("id_field")
            properties = operation["input_schema"].get("properties")
            if field is not None and isinstance(properties, dict) and field not in properties:
                raise ExposesError(
                    f"{where}: exposes/{index}/operations/{number}/resource/id_field: "
                    f"'{field}' names no property of input_schema"
                )


def shared_audience_refusal(
    personal_areas: dict[str, str], for_services: dict[str, str]
) -> str | None:
    """Why a personal area shares its audience with an entry for services (ADR 0045), None
    where none does. Both map an audience to the label of the first entry that uses it: for
    an entry of kind `me`, and for one that lists `service`. The realm sync and `addon
    check` refuse with this text."""
    shared = sorted(personal_areas.keys() & for_services.keys())
    if not shared:
        return None
    audience = shared[0]
    return (
        f"{personal_areas[audience]}: {audience} is the audience of a personal area (kind me)"
        f" and admits persons only, but {for_services[audience]} declares it for services;"
        " give the personal area an audience of its own"
    )


def shared_audience_of(section: list, module: str) -> str | None:
    """`shared_audience_refusal` over the checked section of one module."""
    personal_areas: dict[str, str] = {}
    for_services: dict[str, str] = {}
    for entry in section:
        audience = entry.get("audience")
        if audience is None:
            continue
        label = f"module {module}, entry {entry['id']}"
        if entry["kind"] == "me":
            personal_areas.setdefault(audience, label)
        if "service" in entry["identity"]:
            for_services.setdefault(audience, label)
    return shared_audience_refusal(personal_areas, for_services)


def widget_faults(section: list) -> dict[tuple[int, int], str]:
    """The widgets of a checked section that no start page may offer:
    (entry index, widget index) -> the field and the reason.

    A start page calls the operation of a widget by itself, as the person who looks at it,
    so only a reading operation of the widget's own entry may be named. `input` against the
    operation's `input_schema` and `link_target` are left to the kit's manifest check: the
    core's validator refuses schema keywords it does not implement, and a start page leaves
    an unknown link off."""
    from . import catalog  # it imports this module

    roles = {role["name"] for entry in section for role in entry.get("roles") or ()}
    faults: dict[tuple[int, int], str] = {}
    for index, entry in enumerate(section):
        effects: dict[str, set[str]] = {}
        for operation in entry.get("operations") or ():
            effects.setdefault(operation["name"], set()).add(operation["effect"])
        seen: set[str] = set()
        for number, widget in enumerate(entry.get("widgets") or ()):
            at = f"exposes/{index}/widgets/{number}"
            reason = None
            if widget["id"] in seen:
                reason = f"{at}/id: '{widget['id']}' is declared twice"
            elif effects.get(widget["operation"]) != {"read"}:
                reason = (
                    f"{at}/operation: '{widget['operation']}' is no operation of this entry "
                    "with effect read"
                )
            elif undeclared := sorted(set(widget["visible_for_roles"]) - roles):
                reason = (
                    f"{at}/visible_for_roles: not declared in roles[]: {', '.join(undeclared)}"
                )
            else:
                # The schema leaves the values of `input` open; YAML writes some that
                # JSON has not (a date, NaN, a key that is no string).
                try:
                    catalog.canonical_json(widget.get("input", {}))
                except ValueError as exc:
                    reason = f"{at}/input: has no JSON form ({exc})"
            seen.add(widget["id"])
            if reason:
                faults[(index, number)] = reason
    return faults


def operation_names(section: list) -> set[str]:
    """The operation names a checked section declares, over all of its entries."""
    return {
        operation["name"]
        for entry in section
        for operation in entry.get("operations") or ()
    }


def check_key_tools(knowledge: object, section: list, where: str) -> None:
    """Refuse `key_tools` of a `knowledge:` declaration (contract generation 6) that are no
    operation of the module's own `exposes:` section, which must have passed `check`.

    Since generation 7 the operation names of `exposes` are the one description of the
    tools; a knowledge source repeats them for the model's next step and may not invent
    others (V-10 step 3). Only the shape this check reads is checked here; the rest of
    the declaration is the knowledge map's to check. Raises ExposesError."""
    if knowledge is None:
        return
    sources = knowledge.get("sources") if isinstance(knowledge, dict) else None
    if sources is None:
        return
    if not isinstance(sources, list):
        raise ExposesError(f"{where}: knowledge/sources: must be a list")
    names = operation_names(section)
    for number, source in enumerate(sources):
        access = source.get("access") if isinstance(source, dict) else None
        if not isinstance(access, list):
            continue
        for index, path in enumerate(access):
            tools = path.get("key_tools") if isinstance(path, dict) else None
            if tools is None:
                continue
            pointer = f"{where}: knowledge/sources/{number}/access/{index}/key_tools"
            if not isinstance(tools, list):
                raise ExposesError(f"{pointer}: must be a list of operation names")
            for position, tool in enumerate(tools):
                if not isinstance(tool, str) or tool not in names:
                    raise ExposesError(
                        f"{pointer}/{position}: {str(tool)[:80]!r} is no operation "
                        "of the module's exposes"
                    )

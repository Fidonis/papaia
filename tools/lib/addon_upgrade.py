"""Moving an installed add-on to another version of itself, and one step back.

An upgrade never touches the directory the add-on is registered at. The new
version is a directory of its own (`--path`), and applying it repoints the
deployment entry; the entry it replaces is kept as `previous`, so a rollback is
the same repointing the other way and the old files are still there.

Everything that decides what an upgrade does is a pure function of the two
manifests, the two `.env.example` files and the configuration bundle
(`plan_upgrade`), so `addon upgrade --dry-run` shows what the real run will do.
Nothing in this module calls docker; stopping, backing up and recreating
containers is bash's half of the split.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from . import (
    addon_core_env,
    addon_image_pins,
    addons,
    common,
    compat,
    components,
    deployment,
    gateway_address,
    keycloak_role_sync,
    semver,
)

SCHEMA_VERSION = 1

# Classes of a key that is new in the candidate's .env.example.
KEY_GENERATED = "generated"
KEY_CHANGE_ME = "change_me"
KEY_REPLACE_SECRET = "replace_secret"
KEY_LITERAL = "literal"

_SECRET_HINTS = ("PASS", "SECRET", "TOKEN", "KEY")

# Set on the entry by apply_upgrade and cleared once the upgrade has completed
# (`addon-upgrade-record --outcome=completed`): while it is set, no container has been
# recreated from the version the entry points at, so a retry of that upgrade (the same
# directory, `in_place`) keeps `previous` and its restore point.
PENDING_KEY = "upgrade_pending"

# Outcomes of `addon upgrade` in the audit journal (event `addon_upgrade`): the result
# and error code of each row.
OUTCOMES = {
    "images-refused": ("denied", "images_refused"),
    "switched": ("allowed", None),
    "completed": ("allowed", None),
    "rolled-back": ("failed", "images_refused_after_switch"),
    "recreate-failed": ("failed", "recreate_failed"),
}

# What `addon upgrade --dry-run` says about the image check of the new version.
IMAGES_VERIFIED = "verified"
IMAGES_REFUSED = "refused"
IMAGES_NOT_CHECKED = "not-checked"


class UpgradeError(Exception):
    """A precondition of upgrade or rollback is not met. Nothing was changed."""


@dataclass(frozen=True)
class Candidate:
    """The registered add-on and the version it would move to."""

    name: str
    entry: dict
    current_path: Path
    current_manifest: dict
    new_path: Path
    new_manifest: dict
    # The version before the installed one, when `previous` names one.
    previous_path: Path | None = None

    def image_pins(self, config_dir: Path) -> addon_image_pins.Pins:
        """What the move does to the images the bundle `.env` names."""
        bundle = common.parse_env_file(config_dir / "addons" / self.name / ".env")
        return addon_image_pins.plan(
            self.current_path, self.new_path, bundle, self.previous_path
        )


def previous_path(entry: dict, repo_root: Path) -> Path | None:
    """The directory of the version before the registered one, when the entry names it."""
    previous = entry.get("previous")
    if not isinstance(previous, dict) or not previous.get("path"):
        return None
    return deployment.resolve_addon_path(previous, repo_root)


def registered_entry(deployed: dict, name: str) -> dict:
    entry = next((a for a in deployed.get("addons") or [] if a.get("name") == name), None)
    if entry is None:
        raise UpgradeError(f"addon '{name}' is not registered.")
    if not entry.get("active"):
        raise UpgradeError(
            f"addon '{name}' is not active. Run 'papaia-ctl addon install {name}' first."
        )
    return entry


def _load_manifest(path: Path, name: str, what: str) -> dict:
    manifest, error = deployment.load_addon_manifest(path)
    if manifest is None:
        raise UpgradeError(str(error))
    if manifest.get("name") != name:
        raise UpgradeError(
            f"{what} {path} is the manifest of '{manifest.get('name')}', not of '{name}'."
        )
    return manifest


def _check_same_directory_name(
    name: str, current_path: Path, new_path: Path, entry: dict | None = None
) -> None:
    # An add-on an earlier core installed runs under the name of its directory (its
    # entry records no project, deployment.addon_project): another name would leave the
    # running project orphaned. An entry with a recorded project keeps it anywhere.
    if entry is not None and deployment.is_project_name(entry.get(deployment.PROJECT_KEY)):
        return
    if new_path.name != current_path.name:
        raise UpgradeError(
            f"the directory of the new version is called '{new_path.name}', but addon"
            f" '{name}' is registered in a directory called '{current_path.name}'. Compose"
            " names the project after the directory, so the two must match."
        )


def prepare(deployed: dict, repo_root: Path, name: str, new_path: Path) -> Candidate:
    """Resolve and check everything an upgrade needs before the gate runs."""
    entry = registered_entry(deployed, name)
    if not new_path.is_dir():
        raise UpgradeError(f"--path is not a directory: {new_path}")
    new_path = new_path.resolve()
    current_path = deployment.resolve_addon_path(entry, repo_root)
    _check_same_directory_name(name, current_path, new_path, entry)
    current_manifest, error = deployment.load_addon_manifest(current_path)
    if current_manifest is None:
        raise UpgradeError(f"cannot read the installed version: {error}")
    new_manifest = _load_manifest(new_path, name, "the new version at")
    return Candidate(name, entry, current_path, current_manifest, new_path, new_manifest,
                     previous_path(entry, repo_root))


def manifest_version(manifest: dict) -> str | None:
    version = manifest.get("version")
    return str(version) if version is not None else None


def _direction(old: str | None, new: str | None) -> str:
    if old is None or new is None:
        return "unknown"
    try:
        order = semver.compare(old, new)
    except ValueError:
        return "unknown"
    return "same" if order == 0 else "upgrade" if order < 0 else "downgrade"


def _classify(key: str, value: str, manifest: dict) -> str:
    if common.marks_generated_secret(value):
        return KEY_GENERATED
    if value == "CHANGE_ME":
        return KEY_CHANGE_ME
    if value.startswith("REPLACE_WITH_") or key in (manifest.get("env_replace_secrets") or {}):
        return KEY_REPLACE_SECRET
    return KEY_LITERAL


def _prompt_default(key: str, manifest: dict, core_env: dict[str, str]) -> str | None:
    """What a new CHANGE_ME key falls back to without an answer, if anything."""
    cfg = (manifest.get("env_prompts") or {}).get(key) or {}
    core_key = addons.core_default_key(key, cfg, manifest)
    from_core = core_env.get(core_key, "") if core_key is not None else ""
    if addons.usable_value(from_core):
        return from_core
    default = cfg.get("default")
    return str(default) if default else None


def _env_delta(
    candidate: Candidate,
    current_example: dict[str, str],
    new_example: dict[str, str],
    bundle_env: dict[str, str],
    core_env: dict[str, str],
    image_keys: Collection[str] = (),
) -> dict:
    manifest = candidate.new_manifest
    prompts = manifest.get("env_prompts") or {}
    # The secrets of clients named under `client_secrets` are generated by the upgrade
    # (fill_client_secrets) whatever placeholder the example carries; nothing is copied in.
    managed = {c["secret_env"] for c in keycloak_role_sync.managed_clients(manifest)}
    new_keys = []
    for key, value in new_example.items():
        # A key the core owns is not seeded (lib/addon_core_env.py): nothing to supply.
        if key in bundle_env or addon_core_env.owned(key):
            continue
        kind = _classify(key, value, manifest)
        item: dict = {
            "key": key,
            "class": kind,
            "value": None,
            "default": None,
            "label": None,
            "managed": kind == KEY_REPLACE_SECRET and key in managed,
        }
        if kind == KEY_LITERAL:
            item["value"] = value
        elif kind == KEY_CHANGE_ME:
            item["default"] = _prompt_default(key, manifest, core_env)
            item["label"] = (prompts.get(key) or {}).get("label")
        elif kind == KEY_REPLACE_SECRET:
            item["label"] = ((manifest.get("env_replace_secrets") or {}).get(key) or {}).get("hint")
        new_keys.append(item)
    return {
        "new": new_keys,
        "removed": [k for k in current_example if k not in new_example and k not in image_keys],
        "default_changed": [
            {"key": k, "from": current_example[k], "to": v}
            for k, v in new_example.items()
            if k in current_example
            and k not in image_keys
            and not addon_core_env.owned(k)
            and current_example[k] != v
            and _classify(k, v, manifest) == KEY_LITERAL
            and _classify(k, current_example[k], candidate.current_manifest) == KEY_LITERAL
        ],
    }


def _component_delta(old: dict, new: dict) -> dict:
    before = {c["id"]: c for c in components.parse(old)}
    after = {c["id"]: c for c in components.parse(new)}
    return {
        "added": [
            {"id": i, "name": c["name"], "version": c["version"]}
            for i, c in after.items()
            if i not in before
        ],
        "removed": [
            {"id": i, "name": c["name"], "version": c["version"]}
            for i, c in before.items()
            if i not in after
        ],
        "changed": [
            {"id": i, "name": c["name"], "from": before[i]["version"], "to": c["version"]}
            for i, c in after.items()
            if i in before and before[i]["version"] != c["version"]
        ],
    }


def _as_list(value: object) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _keycloak(manifest: dict) -> tuple[list, dict]:
    cfg = (manifest.get("integration") or {}).get("keycloak") or {}
    return _as_list(cfg.get("clients")), cfg.get("client_mappers") or {}


def _attached(manifest: dict) -> list:
    """The core services the manifest puts on the add-on's networks: `networks.attach`,
    and papaia-audit for `networks.audit`, so a move between the two is no removal."""
    networks = manifest.get("networks") or {}
    # Naming the gateway by its neutral name instead is no change of what is attached.
    found = gateway_address.services_of(_as_list(networks.get("attach")))
    if isinstance(networks.get("audit"), dict) and compat.AUDIT_SERVICE not in found:
        found = [*found, compat.AUDIT_SERVICE]
    return found


def _manifest_delta(old: dict, new: dict) -> dict:
    old_attach = _attached(old)
    new_attach = _attached(new)
    old_clients, old_mappers = _keycloak(old)
    new_clients, new_mappers = _keycloak(new)
    return {
        "version": {"from": manifest_version(old), "to": manifest_version(new)},
        "addon_api": {
            "from": (old.get("requires") or {}).get("addon_api"),
            "to": (new.get("requires") or {}).get("addon_api"),
        },
        "attach": {
            "added": [s for s in new_attach if s not in old_attach],
            "removed": [s for s in old_attach if s not in new_attach],
        },
        "replace_secrets_added": [
            k
            for k in (new.get("env_replace_secrets") or {})
            if k not in (old.get("env_replace_secrets") or {})
        ],
        # The notes of the installed version were shown at its install: only a note this
        # version adds is news. Same text, same note.
        "install_notes_added": [
            n for n in addons.install_notes(new) if n not in addons.install_notes(old)
        ],
        "keycloak": {
            "clients_added": [c for c in new_clients if c not in old_clients],
            "mappers_added": {
                client: [p for p in _as_list(paths) if p not in _as_list(old_mappers.get(client))]
                for client, paths in new_mappers.items()
                if any(p not in _as_list(old_mappers.get(client)) for p in _as_list(paths))
            },
        },
    }


def plan_upgrade(
    candidate: Candidate,
    *,
    current_example: dict[str, str],
    new_example: dict[str, str],
    bundle_env: dict[str, str],
    core_env: dict[str, str],
    pins: addon_image_pins.Pins | None = None,
    env_file: Path = Path(".env"),
) -> dict:
    """What moving to the candidate changes. Pure: reads nothing, writes nothing.

    Values in the configuration bundle are sticky -- an upgrade only ever adds
    keys -- so a key is "new" when the bundle lacks it, whichever example it
    came from. The one exception are the images the bundle names (`pins`,
    lib/addon_image_pins.py): those an installed version shipped follow the new one."""
    pins = pins or addon_image_pins.Pins()
    # What happens to the images is `image_pins` of the plan, not a key that stays.
    env = _env_delta(candidate, current_example, new_example, bundle_env, core_env, pins.keys)
    old_version = manifest_version(candidate.current_manifest)
    new_version = manifest_version(candidate.new_manifest)
    needs_input = [
        item["key"]
        for item in env["new"]
        if item["class"] == KEY_CHANGE_ME and item["default"] is None
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "name": candidate.name,
        "current": {"version": old_version, "path": str(candidate.current_path)},
        "candidate": {"version": new_version, "path": str(candidate.new_path)},
        "direction": _direction(old_version, new_version),
        "in_place": candidate.new_path == candidate.current_path,
        "env": env,
        "components": _component_delta(candidate.current_manifest, candidate.new_manifest),
        "manifest": _manifest_delta(candidate.current_manifest, candidate.new_manifest),
        "needs_input": needs_input,
        "image_pins": addon_image_pins.to_json(pins, env_file, new_version),
    }


def build_plan(candidate: Candidate, config_dir: Path) -> dict:
    """`plan_upgrade` fed from the files on disk."""
    env_file = config_dir / "addons" / candidate.name / ".env"
    return plan_upgrade(
        candidate,
        current_example=common.parse_env_file(candidate.current_path / ".env.example"),
        new_example=common.parse_env_file(candidate.new_path / ".env.example"),
        bundle_env=common.parse_env_file(env_file),
        core_env=addons.core_values(config_dir, candidate.new_manifest),
        pins=candidate.image_pins(config_dir),
        env_file=env_file,
    )


def answerable_keys(plan: dict) -> set[str]:
    """The keys an answers file may set: the ones the plan itself asks about."""
    return {
        item["key"]
        for item in plan["env"]["new"]
        if item["class"] in (KEY_CHANGE_ME, KEY_REPLACE_SECRET)
    }


def read_answers(path: Path) -> dict[str, str]:
    """KEY=VALUE lines. Warns when other users can read the file; never prints values."""
    if not path.is_file():
        raise UpgradeError(f"--answers-file not found: {path}")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        print(
            f"WARNING: {path} is readable by other users; it holds values for the add-on.",
            file=sys.stderr,
        )
    return common.parse_env_file(path)


def _looks_secret(key: str) -> bool:
    return any(hint in key.upper() for hint in _SECRET_HINTS)


def collect_answers(plan: dict, given: dict[str, str], *, interactive: bool) -> dict[str, str]:
    """The answers for a real run: the given ones, plus a prompt for each missing key.

    Raises UpgradeError, listing every problem, when a key the plan needs has no
    value or a given key is not one the plan asks about."""
    allowed = answerable_keys(plan)
    unknown = sorted(k for k in given if k not in allowed)
    if unknown:
        raise UpgradeError(
            "the answers file sets keys this upgrade does not ask for: " + ", ".join(unknown)
        )
    answers = {k: v for k, v in given.items() if v}
    labels = {item["key"]: item["label"] for item in plan["env"]["new"]}
    missing = [k for k in plan["needs_input"] if k not in answers]
    if missing and interactive:
        import getpass

        print("\nThis version needs values for new settings:\n")
        for key in missing:
            ask = getpass.getpass if _looks_secret(key) else input
            try:
                value = ask(f"  {labels.get(key) or key}: ").strip()
            except EOFError:
                break
            if value:
                answers[key] = value
        print()
        missing = [k for k in plan["needs_input"] if k not in answers]
    if missing:
        raise UpgradeError(
            "no value for: "
            + ", ".join(missing)
            + ". Pass them with --answers-file=FILE (KEY=VALUE lines) or run on a terminal."
        )
    return answers


def write_answers(path: Path, answers: dict[str, str]) -> None:
    common.atomic_write_private(path, "".join(f"{k}={v}\n" for k, v in answers.items()))


def apply_upgrade(
    candidate: Candidate,
    plan: dict,
    answers: dict[str, str],
    *,
    config_dir: Path,
    restore_point: str | None,
) -> dict:
    """Seed the new keys, take the answers, move the images the bundle names, repoint the
    entry. Returns the new entry.

    The caller saves `deployed` afterwards and renders; the bundle and the
    checkout `.env` are written here because they must exist before either."""
    name = candidate.name
    entry = candidate.entry
    bundle_env_path = config_dir / "addons" / name / ".env"
    pins = candidate.image_pins(config_dir)  # before the seeding: it adds what is missing
    addon_image_pins.apply(bundle_env_path, pins)
    addons.seed_addon_env(candidate.new_path, config_dir)

    chosen = dict(answers)
    for item in plan["env"]["new"]:
        if item["class"] == KEY_CHANGE_ME and item["key"] not in chosen and item["default"]:
            chosen[item["key"]] = item["default"]
    if chosen:
        common.write_env_file(bundle_env_path, chosen)
    # A managed Keycloak client whose secret is still a placeholder gets one now, before the
    # checkout copy is written: the containers recreated after this must not start with it.
    keycloak_role_sync.fill_client_secrets(candidate.new_manifest, bundle_env_path, name)
    addons.materialize_addon_env(config_dir, candidate.new_path, name)

    new_version = manifest_version(candidate.new_manifest)
    if plan["in_place"]:
        # A retry of an upgrade that never got as far as its containers (the entry is
        # still pending) keeps the version to go back to; any other upgrade in place
        # leaves nothing to go back to.
        if not entry.get(PENDING_KEY):
            entry.pop("previous", None)
    else:
        previous: dict = {
            "path": entry["path"],
            "version": plan["current"]["version"] or entry.get("version"),
        }
        if restore_point:
            previous["restore_point"] = restore_point
        previous[addon_image_pins.RECORD_KEY] = addon_image_pins.record(pins)
        entry["previous"] = {k: v for k, v in previous.items() if v}
    entry["path"] = str(candidate.new_path)
    if new_version is not None:
        entry["version"] = new_version
    entry[PENDING_KEY] = True
    return entry


def audit_detail(entry: dict, new_manifest: dict | None, outcome: str, *,
                 registered_version: str | None = None,
                 restore_point: str | None = None) -> dict:
    """The detail of an `addon_upgrade` audit row: the add-on, the version it moves from
    (while the entry is not switched the registered one, `registered_version` read from
    its manifest, else the entry's; once it is switched the one `previous` records) and
    to (the new directory's manifest), and the outcome. No values of the add-on."""
    switched = bool(entry.get(PENDING_KEY))
    previous = entry.get("previous") if isinstance(entry.get("previous"), dict) else {}
    if switched:
        old = previous.get("version")
    else:
        old = registered_version or entry.get("version")
    detail: dict = {
        "addon": entry.get("name"),
        "from": str(old) if old is not None else None,
        "to": manifest_version(new_manifest or {}),
        "outcome": outcome,
    }
    point = restore_point or (previous.get("restore_point") if switched else None)
    if point:
        detail["restore_point"] = point
    return detail


def rollback_target(deployed: dict, repo_root: Path, name: str) -> tuple[dict, Path, dict]:
    """The entry, the directory it would go back to, and that directory's manifest."""
    entry = registered_entry(deployed, name)
    previous = entry.get("previous")
    if not isinstance(previous, dict) or not previous.get("path"):
        raise UpgradeError(f"addon '{name}' has no previous version to go back to.")
    target = deployment.resolve_addon_path(previous, repo_root)
    if not target.is_dir():
        raise UpgradeError(f"the previous version of '{name}' is gone: {target}")
    _check_same_directory_name(
        name, deployment.resolve_addon_path(entry, repo_root), target, entry
    )
    return entry, target, _load_manifest(target, name, "the previous version at")


def rollback_image_pins(
    entry: dict, current_path: Path, target: Path, config_dir: Path
) -> addon_image_pins.Pins:
    """What going back does to the images the bundle names: what the upgrade recorded, or,
    for an upgrade by a core that recorded nothing, the rule of an upgrade the other way."""
    bundle = common.parse_env_file(config_dir / "addons" / entry["name"] / ".env")
    pins = addon_image_pins.plan_back(
        entry["previous"].get(addon_image_pins.RECORD_KEY), bundle)
    if pins is None:
        pins = addon_image_pins.Pins(
            addon_image_pins.plan(current_path, target, bundle).changes)
    return pins


def apply_rollback(
    entry: dict, target: Path, manifest: dict, *, config_dir: Path,
    pins: addon_image_pins.Pins | None = None,
) -> dict:
    """Repoint the entry at the previous version and forget it. `pins` (rollback_image_pins)
    puts the images the bundle names back. Returns the new entry."""
    name = entry["name"]
    if pins is not None:
        addon_image_pins.apply(config_dir / "addons" / name / ".env", pins)
    addons.seed_addon_env(target, config_dir)
    addons.materialize_addon_env(config_dir, target, name)
    entry["path"] = entry["previous"]["path"]
    version = manifest_version(manifest)
    if version is not None:
        entry["version"] = version
    del entry["previous"]
    entry.pop(PENDING_KEY, None)
    return entry


def format_plan(plan: dict) -> str:
    """The review a terminal operator reads before confirming."""
    cur, new = plan["current"], plan["candidate"]
    lines = [
        f"Upgrade {plan['name']}: {cur['version'] or 'unknown'} -> {new['version'] or 'unknown'}"
    ]
    if plan["direction"] == "downgrade":
        lines.append("  This is a DOWNGRADE.")
    if plan["in_place"]:
        lines.append("  Same directory as the installed version: there will be no way back.")
    lines += [f"  from {cur['path']}", f"  to   {new['path']}"]
    verdict = plan.get("compat")
    if verdict:
        reason = f" ({verdict['reason']})" if verdict["reason"] else ""
        unmet = verdict["status"] == compat.STATUS_INCOMPATIBLE
        if unmet and verdict.get("axis") == compat.REQUIRES_AXIS:
            # Not about the core: other add-ons require what this version does not meet.
            lines.append(f"Add-on requirements: UNMET{reason}")
        else:
            lines.append(f"Compatibility with this core: {verdict['status']}{reason}")

    env = plan["env"]
    if env["new"]:
        lines.append(f"New settings ({len(env['new'])}):")
        for item in env["new"]:
            lines.append(f"  {item['key']}: {_describe_key(item)}")
    if env["removed"]:
        lines.append(
            "No longer in .env.example (your .env keeps them): " + ", ".join(env["removed"])
        )
    for item in env["default_changed"]:
        lines.append(
            f"Default changed, your value stays: {item['key']}: {item['from']} -> {item['to']}"
        )
    pins = plan["image_pins"]
    moved = [f"{p['key']}: {p['from']} -> {p['to']}" for p in pins["replaced"]]
    moved += [f"{p['key']}: {p['from']} -> removed, the default of the compose file applies"
              for p in pins["removed"]]
    if moved:
        lines.append(f"Images your .env names, moved to the new version ({len(moved)}):")
        lines += [f"  {line}" for line in moved]
    if pins["kept"]:
        lines.append("Images your .env names that stay as you set them (see the warning): "
                     + ", ".join(p["key"] for p in pins["kept"]))

    delta = plan["components"]
    if delta["added"] or delta["removed"] or delta["changed"]:
        lines.append("Components:")
        lines += [f"  + {c['name']} {c['version']}" for c in delta["added"]]
        lines += [f"  - {c['name']} {c['version']}" for c in delta["removed"]]
        lines += [f"  ~ {c['name']} {c['from']} -> {c['to']}" for c in delta["changed"]]

    man = plan["manifest"]
    if man["addon_api"]["from"] != man["addon_api"]["to"]:
        lines.append(f"Requires add-on API: {man['addon_api']['from']} -> {man['addon_api']['to']}")
    for verb, key in (("+", "added"), ("-", "removed")):
        if man["attach"][key]:
            lines.append(f"Attached core services {verb} " + ", ".join(man["attach"][key]))
    if man["keycloak"]["clients_added"] or man["keycloak"]["mappers_added"]:
        lines.append(
            "New Keycloak clients or mappers: imported by hand, unless the manifest names the "
            "client under client_secrets (applying the upgrade creates it, or the next "
            "'start' or 'addon start' when Keycloak is not reachable)."
        )
    if plan.get("roles_dropped"):
        lines.append(
            "Realm roles this version no longer declares (they stay unless you confirm their "
            "deletion or pass --delete-roles): " + ", ".join(plan["roles_dropped"])
        )
    notes = man.get("install_notes_added") or []
    if notes:
        lines.append(f"New install notes of this version ({len(notes)}):")
        for note in notes:
            lines.append("  - " + note.replace("\n", "\n    "))
    if plan["needs_input"]:
        lines.append("Needs a value before it can run: " + ", ".join(plan["needs_input"]))
    blocking = (plan.get("data") or {}).get("blocking")
    if blocking:
        lines.append(
            f"Data in the directory of the installed version ({len(blocking)} folder(s)):"
            " REFUSED (see below)"
        )
    images = plan.get("images")
    if images:
        lines.append("Images of the new version: " + {
            IMAGES_VERIFIED: "verified against the bill of materials",
            IMAGES_REFUSED: "REFUSED (see above); the upgrade would stop before anything"
                            " is changed",
            IMAGES_NOT_CHECKED: "not checked",
        }[images["status"]])
    return "\n".join(lines)


def _describe_key(item: dict) -> str:
    kind = item["class"]
    if kind == KEY_GENERATED:
        return "a secret is generated"
    if kind == KEY_LITERAL:
        return f"set to {item['value']}"
    if kind == KEY_REPLACE_SECRET:
        if item.get("managed"):
            return "the secret of a Keycloak client that papaia-ctl creates; it is generated"
        hint = f" ({item['label']})" if item["label"] else ""
        return "a Keycloak client secret to copy in" + hint
    if item["default"] is not None:
        return f"asks for a value, default {item['default']}"
    return "needs a value"

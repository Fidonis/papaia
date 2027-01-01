"""Addon env-bundle handling: seeding, CHANGE_ME prompts, materialization.

The canonical addon .env lives in $PAPAIA_CONFIG_DIR/addons/<name>/ so the
addon repo checkout stays git-pristine (read-only at deploy time); before
containers start, the bundle .env is copied back into the checkout.
"""

from __future__ import annotations

import contextlib
import re
import sys
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import addon_core_env, addon_image_pins, common, idp_bridge


def install_notes(manifest: Mapping) -> list[str]:
    """The steps the manifest's optional `install_notes` adds to the install checklist
    (and, when a newer version adds one, to the follow-ups of `addon upgrade`), in the
    order written. Display only: the key is a list of strings, or a single string for one
    step. An empty entry is no step, and anything that is not a list or a string names none
    (an older core ignores the key altogether)."""
    notes = manifest.get("install_notes")
    if isinstance(notes, str):
        notes = [notes]
    if not isinstance(notes, list):
        return []
    return [str(note).rstrip() for note in notes if note is not None and str(note).strip()]


def seed_addon_env(addon_path: Path, config_dir: Path, name: str | None = None) -> None:
    """Non-destructively seed an addon's .env.example into <config>/addons/<name>/.env.

    The canonical .env lives in the config bundle so the addon repo checkout
    stays git-pristine (read-only at deploy time). Before starting containers,
    materialize_addon_env copies the bundle .env into the checkout.

    Rules:
    - Keys already present in the bundle .env are never touched (sticky).
    - Keys the core owns (lib/addon_core_env.py) are not seeded: the core passes them.
    - Values marked GENERATE_* get a fresh random secret.
    - All other values (CHANGE_ME markers, literals) are copied verbatim.

    The bundle is the add-on's registered `name` when the caller passes one, else the name
    in its manifest. `addon install` passes the registered name: every later step reads
    that bundle, so an entry registered under another name than its manifest's (an install
    of an earlier core) must not split into two bundles.
    """
    example_path = addon_path / ".env.example"
    if not example_path.is_file():
        return

    try:
        manifest_text = (addon_path / "papaia-app.yaml").read_text(encoding="utf-8")
        addon_name = (yaml.safe_load(manifest_text) or {}).get("name", addon_path.name)
    except Exception:
        addon_name = addon_path.name

    bundle_dir = config_dir / "addons" / (name or addon_name)
    common.ensure_owned_dir(bundle_dir)
    env_path = bundle_dir / ".env"

    example_values = common.parse_env_file(example_path)
    existing_keys = set(common.parse_env_file(env_path).keys())

    new_pairs: list[tuple[str, str]] = []
    for key, template_value in example_values.items():
        if key in existing_keys or addon_core_env.owned(key):
            continue
        if common.marks_generated_secret(template_value):
            new_pairs.append((key, common.generate_secret(key)))
        else:
            new_pairs.append((key, template_value))

    if not new_pairs:
        return

    existing_content = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    lines: list[str] = []
    if existing_content and not existing_content.endswith("\n"):
        lines.append("")
    lines.append(f"# --- Addon: {addon_name} (seeded by papaia-ctl) ---")
    for k, v in new_pairs:
        lines.append(f"{k}={v}")

    common.write_env_text(env_path, existing_content + "\n".join(lines) + "\n")


_CHANGE_ME = "CHANGE_ME"


def _set_later(key: str, value: str, filled_at_start: set[str]) -> bool:
    """Whether install or start replaces `value` before `up`: a generated secret, an answer
    to a CHANGE_ME prompt, a REPLACE_WITH_ placeholder, or an empty key the start fills
    (the model key, the secret of a managed client)."""
    if common.marks_generated_secret(value) or value.startswith((_CHANGE_ME, "REPLACE_WITH_")):
        return True
    return value == "" and key in filled_at_start


def _filled_at_start(manifest: dict) -> set[str]:
    """The keys `addon start` fills before `up` when they are empty: the model key of an
    add-on with model needs and the secrets of the clients it names (lib/cli_addon.py)."""
    from . import keycloak_role_sync, model_gateway  # both import the render path

    keys = {c["secret_env"] for c in keycloak_role_sync.managed_clients(manifest)}
    try:
        if model_gateway.module_aliases(manifest):
            keys.add(model_gateway.KEY_VAR)
    except model_gateway.ModelGatewayError:
        keys.add(model_gateway.KEY_VAR)  # refused at start; the listing need not decide
    return keys


def _from_core(
    key: str, value: str, prompts: dict, core_env: dict[str, str], manifest: dict
) -> str | None:
    """The value a non-interactive install writes for a CHANGE_ME key it takes from the
    core (prompt_change_me_vars: `default_from_core`, or the address of one of the
    add-on's own interfaces, see core_default_key), when the core has one; else None."""
    if value != _CHANGE_ME:
        return None
    core_key = core_default_key(key, prompts.get(key) or {}, manifest)
    found = core_env.get(core_key, "") if core_key is not None else ""
    return found if usable_value(found) else None


def image_listing_env(
    addon_path: Path, config_dir: Path, name: str, stand_in: str,
    image_values: Mapping[str, str | None] | None = None,
) -> str:
    """The add-on `.env` that `up` interpolates with, as far as it is known before
    `addon install`: the bundle `.env` of the configuration (sticky, kept as it is) and
    the keys of the checkout's `.env.example` it lacks, as seed_addon_env writes them. A
    CHANGE_ME key whose prompt takes its value from the core (`default_from_core`) gets
    that value, as a non-interactive install writes it (often a path, which a stand-in
    would turn into an undefined volume); every other value install or start sets later
    (see _set_later) is `stand_in`. `image_values` are the image values the move of an
    installed add-on to this version changes (lib/addon_image_pins.py; None: removed).

    `addon install` lists the images twice, with two stand-ins: equal lists show that no
    image depends on a value set later, so the list is the one `up` starts with whatever
    values the install and the start set (lib/sh/addon.sh)."""
    from . import deployment  # deployment imports compat, which reaches back here

    manifest, _ = deployment.load_addon_manifest(addon_path)
    manifest = manifest or {}
    filled = _filled_at_start(manifest)
    prompts = manifest.get("env_prompts") or {}
    core_env = core_values(config_dir, manifest)

    def listed(key: str, value: str) -> str:
        known = _from_core(key, value, prompts, core_env, manifest)
        if known is not None:
            return known
        return stand_in if _set_later(key, value, filled) else value

    bundle_path = config_dir / "addons" / name / ".env"
    text = bundle_path.read_text(encoding="utf-8") if bundle_path.is_file() else ""
    if image_values:
        text = addon_image_pins.edited(text, image_values)
    bundle = common.parse_env_text(text)
    lines: list[str] = []
    for raw in text.splitlines():
        key = raw.partition("=")[0].strip() if "=" in raw.strip() else ""
        value = listed(key, bundle[key]) if key and not raw.strip().startswith("#") else None
        lines.append(raw if value is None or value == bundle[key] else f"{key}={value}")
    for key, value in common.parse_env_file(addon_path / ".env.example").items():
        if key in bundle or addon_core_env.owned(key):
            continue
        lines.append(f"{key}={listed(key, value)}")
    return "".join(f"{line}\n" for line in lines)


def core_values(config_dir: Path, manifest: dict) -> dict[str, str]:
    """The core's values a prompt default reads (`default_from_core`): the root `.env`, and
    `<HOST_KEY>_HOST` of each of the add-on's own web interfaces, the address the core gives
    it (`<host key>.<domain>`, lib/ingress.py), where the root `.env` sets no value for it.
    Without a proxy or a domain there is no such address. With an external Keycloak an
    add-on that attaches `keycloak` gets the provider's endpoints at the bridge
    (lib/idp_bridge.py) instead of the core's own."""
    from . import ingress  # ingress imports gen_override, which reaches back here

    root = common.parse_env_file(Path(config_dir) / ".env")
    try:
        derived = ingress.addon_host_env(manifest, root)
    except ingress.IngressError:
        derived = {}
    return {
        **root,
        **{k: v for k, v in derived.items() if not usable_value(root.get(k, ""))},
        **idp_bridge.addon_defaults(root, manifest),
    }


def usable_value(value: str) -> bool:
    """A value someone set, not an empty one or a placeholder of the templates."""
    return bool(value) and value != _CHANGE_ME and not common.marks_generated_secret(value)


def core_default_key(key: str, cfg: dict, manifest: dict) -> str | None:
    """The core value a CHANGE_ME key of the add-on falls back to: the one its
    `default_from_core` names, else, for a key `<HOST_KEY>_HOST` of one of its own web
    interfaces, that key (the address the core gives the interface, see core_values)."""
    from . import ingress

    if cfg.get("default_from_core"):
        return str(cfg["default_from_core"])
    own = {ingress.host_variable(k) for k in ingress.addon_host_keys(manifest)}
    return key if key in own else None


def resolve_addon_defaults(
    manifest: dict, provider_manifests: dict[str, dict], config_dir: Path
) -> dict[str, str]:
    """Values for the env prompts that declare `default_from_addon: "<addon>:<KEY>"`.

    `provider_manifests` maps each active addon's name to its manifest. The named
    addon must be listed in `requires.addons` and list KEY under `exports`; the value
    is read from that addon's config bundle. Keys a provider does not export are never
    read. Raises ValueError naming the first problem. Returns {prompt key: value}
    for the values that are set."""
    required = {
        entry if isinstance(entry, str) else (entry or {}).get("name")
        for entry in ((manifest.get("requires") or {}).get("addons") or [])
    }
    values: dict[str, str] = {}
    bundles: dict[str, dict[str, str]] = {}
    for key, cfg in (manifest.get("env_prompts") or {}).items():
        source = (cfg or {}).get("default_from_addon")
        if source is None:
            continue
        if not isinstance(source, str) or source.count(":") != 1:
            raise ValueError(f"env_prompts.{key}.default_from_addon must be '<addon>:<KEY>'")
        provider, provider_key = source.split(":")
        if provider not in required:
            raise ValueError(
                f"env_prompts.{key}: add-on '{provider}' is not listed in requires.addons"
            )
        if provider not in provider_manifests:
            raise ValueError(f"env_prompts.{key}: add-on '{provider}' is not installed and active")
        exports = provider_manifests[provider].get("exports") or []
        if not isinstance(exports, list) or provider_key not in exports:
            raise ValueError(
                f"env_prompts.{key}: add-on '{provider}' does not export '{provider_key}'"
            )
        if provider not in bundles:
            bundles[provider] = common.parse_env_file(config_dir / "addons" / provider / ".env")
        value = bundles[provider].get(provider_key, "")
        if value and value != _CHANGE_ME and not common.marks_generated_secret(value):
            values[key] = value
    return values


def _answer_problem(answer: str, cfg: dict) -> str | None:
    """Why an answer does not fit the `type` or the `pattern` of its prompt, or None. The
    whole answer has to match the pattern, as in papaia-manager."""
    kind = cfg.get("type")
    try:
        if kind == "url":
            url = urlsplit(answer)
            if url.scheme not in ("http", "https") or not url.netloc:
                raise ValueError
        elif kind == "integer":
            int(answer)
        elif kind == "decimal" and not Decimal(answer).is_finite():
            raise ValueError
    except (ValueError, InvalidOperation):
        return {
            "url": "it is not an address with http:// or https:// and a host",
            "integer": "it is not a whole number",
            "decimal": "it is not a number (with a decimal point)",
        }[kind]
    pattern = cfg.get("pattern")
    if isinstance(pattern, str) and pattern:
        # A pattern that is no regular expression is the manifest's mistake, not the answer's.
        with contextlib.suppress(re.error):
            if not re.fullmatch(pattern, answer):
                return f"it does not match {pattern}"
    return None


def _ask(question: str, cfg: dict, default: str) -> str | None:
    """The answer to one question: asked again, with the hint, until it fits. Enter takes the
    default as it is, like an install without a terminal, and leaves an `optional` value
    empty. None at the end of input (Ctrl-D): the value stays open."""
    while True:
        try:
            answer = input(question).strip()
        except EOFError:
            print()
            return None
        if not answer and (default or cfg.get("optional") is True):
            return default
        problem = _answer_problem(answer, cfg) if answer else "a value is needed"
        if problem is None:
            return answer
        print(f"    Not taken: {problem}.")
        if cfg.get("hint"):
            print(f"    {cfg['hint']}")


def prompt_change_me_vars(
    env_path: Path,
    manifest: dict,
    config_dir: Path,
    addon_defaults: dict[str, str] | None = None,
) -> dict[str, str]:
    """Prompt interactively for CHANGE_ME values in the seeded bundle env.

    Returns a dict of key→value pairs the caller should write back.
    Non-interactive stdin → warns on stderr and returns {} (values stay CHANGE_ME).
    `addon_defaults` (from resolve_addon_defaults) fills keys non-interactively and
    is offered as the default interactively, without echoing the value. An answer that is
    empty or does not fit its prompt is asked again (_ask).
    """
    addon_defaults = addon_defaults or {}
    env_vals = common.parse_env_file(env_path)
    # A key the core owns wins nowhere, also when an earlier core seeded it as CHANGE_ME.
    change_me_keys = [
        k for k, v in env_vals.items() if v == _CHANGE_ME and not addon_core_env.owned(k)
    ]
    if not change_me_keys:
        return {}

    prompts_cfg = manifest.get("env_prompts") or {}

    if not sys.stdin.isatty():
        core_env = core_values(config_dir, manifest)
        auto_filled: dict[str, str] = {}
        still_change_me: list[str] = []

        for key in change_me_keys:
            cfg = prompts_cfg.get(key) or {}
            if key in addon_defaults:
                auto_filled[key] = addon_defaults[key]
                continue
            core_key = core_default_key(key, cfg, manifest)
            if core_key is not None:
                value = core_env.get(core_key, "")
                if usable_value(value):
                    auto_filled[key] = value
                    continue
            still_change_me.append(key)

        if still_change_me:
            print(
                "\nWARNING: Non-interactive mode — the following keys still contain CHANGE_ME in\n"
                f"  {env_path}\n"
                "  Set them before running 'papaia-ctl addon start':\n",
                file=sys.stderr,
            )
            for key in still_change_me:
                print(f"  {key}", file=sys.stderr)
            print(file=sys.stderr)

        return auto_filled

    print("\nFill in environment-specific values (press Enter to accept the default, Ctrl-D to "
          "leave a value open for now):\n")
    updates: dict[str, str] = {}
    core_env: dict[str, str] | None = None

    for key in change_me_keys:
        cfg = prompts_cfg.get(key) or {}
        label = cfg.get("label") or key
        default = cfg.get("default", "")

        core_key = core_default_key(key, cfg, manifest)
        if core_key is not None:
            if core_env is None:
                core_env = core_values(config_dir, manifest)
            value = core_env.get(core_key, "")
            default = value if usable_value(value) else default

        if key in addon_defaults:
            source = str(cfg.get("default_from_addon", "")).split(":")[0]
            answer = _ask(f"  {label} [value from {source}]: ", cfg, addon_defaults[key])
        else:
            default = "" if default is None else str(default)
            suffix = f" [{default}]" if default else ""
            answer = _ask(f"  {label}{suffix}: ", cfg, default)
        if answer is not None:
            updates[key] = answer

    print()
    return updates


# What `up` gets for a key the core fills after `up` and that is still empty: the module key,
# before LiteLLM runs. Not a key: the add-on's model calls fail until `start` has made the
# key and started the add-on again (lib/sh/lifecycle.sh, _model_keys_sync).
PENDING_STAND_IN = "papaia-pending"


def filled_later(manifest: dict, env: dict[str, str]) -> set[str]:
    """The keys of `env` that the core fills after the add-on's first `up` and that have no
    value yet: the module key before LiteLLM runs, the secret of a managed client that is
    still a placeholder."""
    return {key for key in _filled_at_start(manifest) if _set_later(key, env.get(key, ""), {key})}


def _with_stand_ins(text: str, keys: set[str], stand_in: str) -> str:
    """`text` of an env file with the value of each key in `keys` replaced by `stand_in`,
    every other line kept as it is; a key the file lacks is appended."""
    lines, seen = [], set()
    for raw in text.splitlines():
        comment = raw.strip().startswith("#")
        key = raw.partition("=")[0].strip() if "=" in raw and not comment else ""
        if key in keys:
            lines.append(f"{key}={stand_in}")
            seen.add(key)
        else:
            lines.append(raw)
    lines += [f"{key}={stand_in}" for key in sorted(keys - seen)]
    return "".join(f"{line}\n" for line in lines)


def start_listing_env(addon_path: Path, config_dir: Path, name: str, stand_in: str) -> str:
    """The add-on `.env` the image check of a start lists with: the one `up` interpolates
    with (the bundle `.env`, which materialize_addon_env copies over the checkout's, else
    the checkout's),
    each key the core fills after `up` and that is still empty (filled_later) given
    `stand_in`. Listed with two stand-ins, equal lists show that no image depends on it,
    so the images `up` starts now with PENDING_STAND_IN are the ones it starts later with
    the real value."""
    from . import deployment  # deployment imports compat, which reaches back here

    manifest, _ = deployment.load_addon_manifest(addon_path)
    bundle = config_dir / "addons" / name / ".env"
    source = bundle if bundle.is_file() else addon_path / ".env"
    text = source.read_text(encoding="utf-8") if source.is_file() else ""
    keys = filled_later(manifest or {}, common.parse_env_file(source))
    return _with_stand_ins(text, keys, stand_in)


def materialize_addon_env(config_dir: Path, addon_path: Path, addon_name: str) -> None:
    """Copy the canonical bundle .env into the addon checkout before compose up.

    The addon's docker-compose.yml uses `env_file: ./.env`. This function
    ensures the checkout .env is always in sync with the config bundle. A key the core
    fills after `up` and that is still empty (the module key before LiteLLM runs) gets
    PENDING_STAND_IN in the copy, so a compose file that requires it (`${KEY:?}`) still
    comes up; `start` makes the key after `up` and starts the add-on again with it. The
    bundle keeps the empty value. A key the core owns that the bundle names (an earlier
    core seeded it) gets the core's value in the copy (lib/addon_core_env.py); the bundle
    keeps its line.
    """
    from . import deployment  # deployment imports compat, which reaches back here

    bundle_env = config_dir / "addons" / addon_name / ".env"
    target_env = addon_path / ".env"
    common.restrict_env_file(bundle_env)
    if bundle_env.is_file():
        # The bundle .env holds secrets (the module key among them): the copy the
        # containers read keeps the owner-only mode of the bundle.
        common.copy_env_file(bundle_env, target_env)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        text = materialized_env_text(config_dir, addon_name, manifest or {})
        if text != bundle_env.read_text(encoding="utf-8"):
            common.write_env_text(target_env, text)


def materialized_env_text(config_dir: Path, addon_name: str, manifest: dict) -> str:
    """The text materialize_addon_env copies into the add-on's checkout: the bundle `.env`
    with PENDING_STAND_IN for the keys the core fills after `up` and the core's values for
    the keys the core owns. Empty without a bundle `.env`."""
    bundle_env = config_dir / "addons" / addon_name / ".env"
    if not bundle_env.is_file():
        return ""
    text = bundle_env.read_text(encoding="utf-8")
    bundle = common.parse_env_file(bundle_env)
    keys = filled_later(manifest, bundle)
    if keys:
        text = _with_stand_ins(text, keys, PENDING_STAND_IN)
    if any(addon_core_env.owned(key) for key in bundle):
        text = addon_core_env.with_core_values(text, common.parse_env_file(config_dir / ".env"))
    return text


# A value only the operator can supply: CHANGE_ME, or REPLACE_WITH_ for the secret of a
# Keycloak client that is copied in by hand after the client is imported.
PLACEHOLDER_PREFIXES = (_CHANGE_ME, "REPLACE_WITH_")


def unset_placeholders(config_dir: Path, addon_name: str, manifest: dict) -> list[str]:
    """The keys of the add-on's `.env`, as `up` would read it (materialized_env_text), whose
    value still begins with CHANGE_ME or REPLACE_WITH_: values the install did not get and
    the start does not fill (generated secrets, secrets of managed clients and the model
    key are filled or stand in by then). A key the manifest declares optional
    (`env_prompts.<key>.optional: true`) is the add-on's own business and not listed."""
    prompts = manifest.get("env_prompts") or {}
    if not isinstance(prompts, dict):
        prompts = {}
    found = common.parse_env_text(materialized_env_text(config_dir, addon_name, manifest))
    return [
        key for key, value in found.items()
        if value.startswith(PLACEHOLDER_PREFIXES)
        and not (isinstance(prompts.get(key), dict) and prompts[key].get("optional") is True)
    ]

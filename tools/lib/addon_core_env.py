"""The keys of an add-on's environment that the core owns.

`papaia-ctl setup` writes them into the root `.env`, and modules read them from there
(docs/architecture.md, "Keys the core owns"): the project of the installation, its
configuration directory, the directory of the platform PKI, the security profile (ADR 0022),
the mode of the installation and the address of the model gateway (lib/gateway_address.py).
A module's `.env.example` may still name them, for its
own operation without the core; in the core's installation an add-on's `.env` cannot shadow
or blank them:

* `addon install` and `addon upgrade` do not seed them from the `.env.example` and ask for
  none of them (lib/addons.py, lib/addon_upgrade.py);
* every `docker compose` of an add-on (lib/sh/addon.sh `_addon_compose_with_env`, on a node
  lib/node_shell.py) passes a third env file after the root `.env` and the add-on's `.env`
  with these keys alone and the core's values (`env_text`), so they win the interpolation;
  what resolves an add-on's compose file in Python (backup bind directories, the subnet
  pool, a node's data directories) does the same (`interpolation_env`);
* the copy of the add-on's `.env` that `up` reads (lib/addons.py `materialize_addon_env`)
  carries the core's value for each of them it names (`with_core_values`), for a service
  that reads the file with `env_file: ./.env`.

An add-on `.env` an earlier core seeded keeps its lines for these keys; they win nowhere.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from . import common, gateway_address, security_profile

PROJECT = "PAPAIA_PROJECT"
CONFIG_DIR = "PAPAIA_CONFIG_DIR"
PKI_DIR = "PAPAIA_PKI_DIR"
PROFILE = security_profile.KEY
MODE = "PAPAIA_MODE"
MODEL_GATEWAY = gateway_address.KEY
# The mode of every add-on in the core's installation: it runs in the suite (platform
# kit: with `suite`, a module refuses to start without what the suite gives it, such as
# the halt folder).
SUITE = "suite"

# The keys, in the order the env file names them.
KEYS: tuple[str, ...] = (PROJECT, CONFIG_DIR, PKI_DIR, PROFILE, MODE, MODEL_GATEWAY)

_PLAIN = re.compile(r"\A[A-Za-z0-9_./:@+,=-]*\Z")


def owned(key: str) -> bool:
    """Whether the core owns `key` of an add-on's environment."""
    return key in KEYS


def values(root: Mapping[str, str]) -> dict[str, str]:
    """The core's value of each key, from its root `.env` (`root`):

    * `PAPAIA_PROJECT`: as written by setup, else the compose project, else `papaia`;
    * `PAPAIA_CONFIG_DIR`: as written by setup;
    * `PAPAIA_PKI_DIR`: as written by setup, else `<PAPAIA_CONFIG_DIR>/pki` (always that);
    * the security profile (`security_profile.KEY`): `standard` when empty, as
      security_profile has it;
    * `PAPAIA_MODE`: what the root `.env` says, else `suite`;
    * `PAPAIA_MODEL_GATEWAY_URL`: what the root `.env` says (a node of a distributed
      installation carries it in its bundle), else `http://model-gateway:4000`.

    Any other key the root `.env` lacks is empty, so an add-on's `.env` cannot set it
    either."""
    config_dir = str(root.get(CONFIG_DIR) or "")
    try:
        profile = security_profile.name_of(dict(root))
    except security_profile.ProfileError:
        # render and the realm sync refuse it; a `stop` or `down` of the add-on still runs.
        profile = str(root.get(PROFILE) or "")
    return {
        PROJECT: str(root.get(PROJECT) or root.get("COMPOSE_PROJECT_NAME") or "papaia"),
        CONFIG_DIR: config_dir,
        PKI_DIR: str(root.get(PKI_DIR) or (f"{config_dir.rstrip('/')}/pki" if config_dir else "")),
        PROFILE: profile,
        MODE: str(root.get(MODE) or SUITE),
        MODEL_GATEWAY: str(root.get(MODEL_GATEWAY) or gateway_address.URL),
    }


def _line(key: str, value: str) -> str:
    """`key=value` as Compose reads an env file: plain when it can be, else quoted."""
    if _PLAIN.match(value):
        return f"{key}={value}"
    if "'" not in value and "\n" not in value:
        return f"{key}='{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'{key}="{escaped}"'


def env_text(root: Mapping[str, str]) -> str:
    """The env file `docker compose` gets last for an add-on: the keys alone."""
    found = values(root)
    lines = ["# The keys of an add-on's environment the core owns (lib/addon_core_env.py)."]
    lines += [_line(key, found[key]) for key in KEYS]
    return "".join(f"{line}\n" for line in lines)


def with_core_values(text: str, root: Mapping[str, str]) -> str:
    """`text` of an add-on's `.env` with the core's value for each owned key it names;
    every other line, comments included, kept as it is. A key it does not name is not
    added."""
    found = values(root)
    lines = []
    for raw in text.splitlines():
        comment = raw.strip().startswith("#")
        key = raw.partition("=")[0].strip() if "=" in raw and not comment else ""
        lines.append(_line(key, found[key]) if owned(key) else raw)
    return "".join(f"{line}\n" for line in lines)


def interpolation_env(root: Mapping[str, str], *addon_envs: Mapping[str, str]) -> dict[str, str]:
    """What Compose interpolates an add-on's files with (lib/sh/addon.sh): the root `.env`,
    then the add-on's own (`addon_envs`, later ones win), then the keys the core owns with
    the core's values. For the places that resolve an add-on's compose file themselves."""
    env = dict(root)
    for addon_env in addon_envs:
        env.update(addon_env)
    env.update(values(root))
    return env


def write(root_env: Path, out: Path) -> None:
    """Write env_text of the root `.env` at `root_env` to `out`."""
    common.atomic_write_private(out, env_text(common.parse_env_file(root_env)))

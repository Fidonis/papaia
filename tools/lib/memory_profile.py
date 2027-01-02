"""The core profile `memory` (docs/adr/0052): its file secrets, the key it shares with the
model gateway, and what the chat's configuration needs while it is on.

Two folders below `infra/memory/`, mounted as folders so that a new file counts at once:

- `gateway/`: the key LiteLLM proves itself with. LiteLLM mounts the folder always, and its
  memory hook asks papaia-memory only while the key lies in it. `render` writes the key with
  the profile and removes it without, so switching the memory off needs no restart.
- `run/`: what papaia-memory reads again on change: `settings.json`, the switches of the
  installation (`papaia-ctl settings set memory.<name>`), and `model-key`, the module's own
  key of the model gateway (lib/model_gateway.py).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from . import common, gateway_address

PROFILE = "memory"
MODULE = "papaia-memory"
AUDIENCE = "papaia-memory"
MODULE_DIR = "infra/memory"
RUN_DIR = Path(MODULE_DIR) / "run"
SETTINGS_FILE = RUN_DIR / "settings.json"
MODEL_KEY_FILE = RUN_DIR / "model-key"
SETTINGS_FORMAT = "papaia.memory-settings/1"
OVERLAY = "overlay/platform/memory.yaml"
# The switches of the installation: name -> what a new installation has. Learning reads what
# persons write in their conversations, so an operator switches it on deliberately
# (docs/memory.md, "Before you switch learning on").
SWITCHES = {"company": True, "teams": True, "personal": True, "learning": False,
            "modules": True}
# Modules get the entries of the company for requests without a person, only when they ask for
# them; `modules_off` names the ones that never do (docs/memory.md, "Requests without a person").
MODULES_OFF = "modules_off"
_MODULE_RE = re.compile(r"(?=.{1,64}\Z)[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
# Knowledge of the company and of teams that comes about from what several persons say
# (docs/memory.md): name -> (what a new installation has, what it takes). It counts only
# while learning is on.
GATHER: dict[str, tuple[str | int, tuple[str, ...] | range]] = {
    "gather_company": ("review", ("off", "review", "auto")),
    "gather_teams": ("review", ("off", "review", "auto")),
    "gather_min_company": (3, range(2, 101)),
    "gather_min_team": (3, range(2, 101)),
    "gather_consent": ("opt_out", ("opt_out", "opt_in")),
}
DEFAULTS: dict[str, bool | str | int | list[str]] = {
    **SWITCHES, MODULES_OFF: [], **{name: default for name, (default, _) in GATHER.items()}}
GROUPS_CLAIM = "memory_groups"
SECRETS_DIR = Path(MODULE_DIR) / "secrets"
GATEWAY_DIR = Path(MODULE_DIR) / "gateway"
GATEWAY_KEY = GATEWAY_DIR / "gateway-key"
# What a module proves itself with at the gateway, next to the token of the person: the chat
# hands the token to its tool servers as well, this value to nobody else. The chat and the
# workplace have a key each, so that one can be told from the other and replaced alone.
CHAT_KEY = GATEWAY_DIR / "chat-key"
WORK_KEY = GATEWAY_DIR / "work-key"
MODULE_KEY_HEADER = "x-papaia-module-key"
# The folder the workplace mounts: a copy of its own key and nothing else.
WORK_DIR = Path(MODULE_DIR) / "work"
WORK_KEY_COPY = WORK_DIR / "key"
TOOLS_FILE = GATEWAY_DIR / "tools.json"
TOOLS_FORMAT = "papaia.memory-tools/1"
# Which model keys belong to a module: digest of the key's id -> module. The id itself may act
# as a credential in LiteLLM, so it is not written here.
MODULE_KEYS_FILE = GATEWAY_DIR / "modules.json"
MODULE_KEYS_FORMAT = "papaia.memory-modules/1"
_MODULE_KEY_DOMAIN = b"papaia.memory-module/1\x00"
# Tools of the chat itself that run inside the installation: the search in attached files
# asks librechat-ragapi, which embeds on the gateway.
INSIDE_TOOLS = {"file_search": "professional_secret"}
# The tool servers of the core that carry what they are told out of the installation: a search
# text, the address of a page. The catalog says who may use them and with what (`internal`); for
# the memory they are outside, or an instruction in a web page fetches what the model knows.
# By audience, the name an entry of the catalog keeps (tests/test_memory_profile.py).
# The sandbox is one of them: with a released network, code sends out what it is given.
OUTSIDE_AUDIENCES = frozenset({"mcp-firecrawl", "mcp-websearch", "mcp-sandbox"})
# LibreChat writes its whole configuration to its log when it starts, so the file names a
# variable and the override of the service (render_core) carries the value.
CHAT_KEY_VAR = "PAPAIA_MEMORY_CHAT_KEY"
# The passwords of the database owner and of the five service roles, and the gateway's key.
FILE_SECRETS = (
    *(SECRETS_DIR / f"memory_{role}_password"
      for role in ("owner", "person", "editor", "gather", "lifecycle", "audit")),
    GATEWAY_KEY,
    CHAT_KEY,
    WORK_KEY,
)
# 32 random bytes as hex: what a file must hold to count as a secret of this profile.
_SECRET_RE = re.compile(r"[0-9a-f]{64}")
# The request header the gateway's hook reads (src/ai/litellm/papaia_hooks.py).
PERSON_TOKEN_HEADER = "x-papaia-person-token"
PERSON_TOKEN = "{{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
# Where a learned entry comes from: the conversation, named by its id alone.
CONVERSATION_HEADER = "x-papaia-conversation"
CONVERSATION = "{{LIBRECHAT_BODY_CONVERSATIONID}}"
GATEWAY_URLS = tuple(url + path for url in gateway_address.URLS for path in ("", "/v1"))


class MemoryProfileError(Exception):
    """A secret of the profile cannot be used. The message names the file, never a value."""


def groups_mapper(*, access: bool) -> dict:
    """The mapper that names the groups of a person with their full paths. `access`: in the
    access token (the exchange scope of papaia-memory alone); otherwise only in the answer
    of the userinfo endpoint, because the chat hands its token to every tool server."""
    return {
        "name": "papaia-memory-groups",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": {
            "claim.name": GROUPS_CLAIM,
            "full.path": "true",
            "multivalued": "true",
            "access.token.claim": "true" if access else "false",
            "id.token.claim": "false",
            "introspection.token.claim": "false",
            "userinfo.token.claim": "false" if access else "true",
        },
    }


def fits(name: str, value: object) -> bool:
    if name in SWITCHES:
        return isinstance(value, bool)
    if name == MODULES_OFF:
        return isinstance(value, list) and len(value) <= 64 and all(
            isinstance(module, str) and _MODULE_RE.fullmatch(module) for module in value)
    if name not in GATHER or isinstance(value, bool):
        return False
    return value in GATHER[name][1]


CHAT_CLIENT = "librechat"
# Its mappers that serve the memory: the audience of its token, and the groups in the answer of
# the userinfo endpoint, which every tool server that gets the token could ask.
CHAT_MAPPERS = ("papaia-memory-audience", "papaia-memory-groups")


def without_chat_mappers(realm: dict) -> None:
    """Takes both out of a rendered realm: with the profile off nobody needs them."""
    for client in realm.get("clients") or []:
        if client.get("clientId") == CHAT_CLIENT:
            client["protocolMappers"] = [m for m in client.get("protocolMappers") or []
                                         if m.get("name") not in CHAT_MAPPERS]


def parse(name: str, text: str) -> bool | str | int | list[str]:
    """The value an operator typed; ValueError names what the setting takes."""
    if name in SWITCHES:
        if text not in ("on", "off"):
            raise ValueError("the value must be on or off")
        return text == "on"
    if name == MODULES_OFF:
        modules = [] if text == "none" else sorted(set(text.split(",")))
        if not fits(name, modules):
            raise ValueError("the value must be names of modules separated by commas, or none")
        return modules
    takes = GATHER[name][1]
    value: str | int = int(text) if isinstance(takes, range) and text.isascii() \
        and text.isdigit() else text
    if not fits(name, value):
        raise ValueError(f"the value must be a number from {takes[0]} to {takes[-1]}"
                         if isinstance(takes, range) else f"the value must be {', '.join(takes)}")
    return value


def shown(value: object) -> str:
    if isinstance(value, list):
        return ",".join(value) or "none"
    return ("on" if value else "off") if isinstance(value, bool) else str(value)


def stored_switches(config_dir: Path) -> dict[str, bool | str | int | list[str]]:
    """The switches in effect. A file that cannot be read is an error, never a default: a
    memory the operator switched off must not come back by a typo."""
    path = config_dir / OVERLAY
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return dict(DEFAULTS)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise MemoryProfileError(f"{OVERLAY}: cannot be read ({type(exc).__name__})") from None
    if not isinstance(data, dict) or not set(data) <= set(DEFAULTS) or not all(
        fits(name, value) for name, value in data.items()
    ):
        raise MemoryProfileError(
            f"{OVERLAY}: a key or value is not known; the keys are {', '.join(DEFAULTS)}")
    return {**DEFAULTS, **data}


def write_settings(config_dir: Path, *, four_eyes: bool) -> None:
    """run/settings.json, which papaia-memory reads again as soon as it is replaced."""
    if not (config_dir / RUN_DIR).is_dir():
        return  # never started with the profile; `ensure_files` writes it then
    text = json.dumps({"format": SETTINGS_FORMAT, **stored_switches(config_dir),
                       "four_eyes": four_eyes}, sort_keys=True) + "\n"
    common.write_if_changed(config_dir / SETTINGS_FILE, text, mode=0o644)


def ensure_files(config_dir: Path, profiles: set[str] | frozenset[str] | list[str], *,
                 four_eyes: bool = True) -> None:
    """The gateway's folder always exists (Compose must not make it as root). With the
    profile on, every secret lies in a file of its own, made once and never changed: the
    owner's password opened the database. With it off, the gateway's key is gone; it is the
    one secret that is made anew when the profile returns."""
    common.ensure_dir(config_dir / GATEWAY_DIR)
    # The files below are readable for the users of the containers that mount them; nobody
    # else on the host comes past this folder.
    os.chmod(config_dir / MODULE_DIR, 0o700)
    os.chmod(config_dir / GATEWAY_DIR, 0o700)
    common.ensure_dir(config_dir / WORK_DIR)
    # The workplace runs as a user of its image (999), not as the owner: it opens its key by
    # name in this folder. Nobody else on the host comes past the folder above.
    os.chmod(config_dir / WORK_DIR, 0o711)
    if PROFILE not in profiles:
        (config_dir / GATEWAY_KEY).unlink(missing_ok=True)
        (config_dir / CHAT_KEY).unlink(missing_ok=True)
        (config_dir / WORK_KEY).unlink(missing_ok=True)
        (config_dir / WORK_KEY_COPY).unlink(missing_ok=True)
        (config_dir / TOOLS_FILE).unlink(missing_ok=True)
        (config_dir / MODULE_KEYS_FILE).unlink(missing_ok=True)
        return
    common.ensure_dir(config_dir / SECRETS_DIR)
    os.chmod(config_dir / SECRETS_DIR, 0o700)
    common.ensure_dir(config_dir / RUN_DIR)
    os.chmod(config_dir / RUN_DIR, 0o755)
    write_settings(config_dir, four_eyes=four_eyes)
    for rel in FILE_SECRETS:
        path = config_dir / rel
        try:
            value = path.read_text(encoding="ascii")
        except FileNotFoundError:
            # The folder is the owner's alone; the containers read the file as their own user.
            common.atomic_write(path, secrets.token_hex(32), mode=0o644)
            continue
        except (OSError, ValueError) as exc:
            raise MemoryProfileError(f"{rel}: cannot be read ({type(exc).__name__})") from exc
        if not _SECRET_RE.fullmatch(value):
            raise MemoryProfileError(
                f"{rel}: not a secret papaia-ctl made; restore the file from the backup"
            )
    common.write_if_changed(config_dir / WORK_KEY_COPY,
                            (config_dir / WORK_KEY).read_text(encoding="ascii"), mode=0o644)


def chat_configuration(merged: Any, profiles: set[str] | frozenset[str] | list[str]) -> Any:
    """librechat.yaml with the profile on: the chat sends the person's token along to the
    model gateway, and to no other address, and its own memory is off (it would hand every
    entry to every model). Applied to the finished configuration, so that an endpoint of the
    operator's overlay is covered too."""
    if PROFILE not in profiles or not isinstance(merged, Mapping):
        return merged
    out = dict(merged)
    out["memory"] = {**(merged.get("memory") or {}), "disabled": True}
    endpoints = merged.get("endpoints")
    custom = endpoints.get("custom") if isinstance(endpoints, Mapping) else None
    if isinstance(custom, list):
        out["endpoints"] = {**endpoints, "custom": [_with_token(entry) for entry in custom]}
    return out


def work_slug(entry_id: str) -> str:
    """The name the workplace gives a server of the platform catalog, the front of the names
    of its tools (papaia-work, mcp/directory.py). A second server of the same name gets a
    number there and is an unknown one here."""
    return (re.sub(r"[^a-z0-9]+", "-", entry_id.lower()).strip("-") or "server")[:30]


def write_tools(config_dir: Path, servers: Mapping[str, str],
                work: Mapping[str, str] | None = None) -> None:
    """gateway/tools.json: the class of what each tool of the chat and of the workplace may be
    told, from the platform catalog alone. The gateway makes a call of any other tool again
    without the entries above `public`, so a server the catalog does not describe, the web
    search and the code interpreter are left out here."""
    if not (config_dir / GATEWAY_KEY).is_file():
        (config_dir / TOOLS_FILE).unlink(missing_ok=True)
        return
    text = json.dumps({"format": TOOLS_FORMAT, "modules": {
        "chat": {"tools": INSIDE_TOOLS, "servers": dict(sorted(servers.items()))},
        "work": {"tools": {}, "servers": dict(sorted((work or {}).items()))},
    }}, indent=1) + "\n"
    common.write_if_changed(config_dir / TOOLS_FILE, text, mode=0o644)


def note_module_key(config_dir: Path, module: str, key_id: str | None) -> None:
    """gateway/modules.json: the one key of the module, or none any more. Called for every
    module at each `start`, so the list is complete after the profile was switched on."""
    if not (config_dir / GATEWAY_KEY).is_file():
        return
    path = config_dir / MODULE_KEYS_FILE
    try:
        found = json.loads(path.read_text(encoding="utf-8"))["modules"]
        modules = {k: v for k, v in found.items() if v != module}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        modules = {}  # an unlisted key only gets no memory; the next start lists it again
    if key_id is not None:
        modules[hashlib.sha256(_MODULE_KEY_DOMAIN + key_id.encode()).hexdigest()] = module
    common.write_if_changed(path, json.dumps(
        {"format": MODULE_KEYS_FORMAT, "modules": modules}, indent=1, sort_keys=True) + "\n",
        mode=0o644)


def chat_environment(config_dir: Path) -> dict[str, str]:
    """What the container of the chat gets besides; empty while the profile is off."""
    try:
        return {CHAT_KEY_VAR: (config_dir / CHAT_KEY).read_text(encoding="ascii")}
    except FileNotFoundError:
        return {}


def _with_token(entry: Any) -> Any:
    if not isinstance(entry, Mapping):
        return entry
    if str(entry.get("baseURL", "")).rstrip("/") not in GATEWAY_URLS:
        return entry
    kept = {k: v for k, v in (entry.get("headers") or {}).items()
            if str(k).lower() not in (PERSON_TOKEN_HEADER, CONVERSATION_HEADER, MODULE_KEY_HEADER)}
    return {**entry, "headers": {**kept, PERSON_TOKEN_HEADER: PERSON_TOKEN,
                                 CONVERSATION_HEADER: CONVERSATION,
                                 MODULE_KEY_HEADER: f"${{{CHAT_KEY_VAR}}}"}}

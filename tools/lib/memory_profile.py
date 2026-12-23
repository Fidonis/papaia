"""The core profile `memory` (docs/adr/0050): its file secrets, the key it shares with the
model gateway, and what the chat's configuration needs while it is on.

The profile's switch is one file: LiteLLM mounts the folder `infra/memory/gateway` always,
and its memory hook asks papaia-memory only while the key lies in it. `render` writes the
key with the profile and removes it without, so switching the memory off needs no restart
of the gateway.
"""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import common

PROFILE = "memory"
MODULE_DIR = "infra/memory"
SECRETS_DIR = Path(MODULE_DIR) / "secrets"
GATEWAY_DIR = Path(MODULE_DIR) / "gateway"
GATEWAY_KEY = GATEWAY_DIR / "gateway-key"
# The passwords of the database owner and of the four service roles, and the gateway's key.
FILE_SECRETS = (
    *(SECRETS_DIR / f"memory_{role}_password"
      for role in ("owner", "person", "company", "lifecycle", "audit")),
    GATEWAY_KEY,
)
# 32 random bytes as hex: what a file must hold to count as a secret of this profile.
_SECRET_RE = re.compile(r"[0-9a-f]{64}")
# The request header the gateway's hook reads (src/ai/litellm/papaia_hooks.py).
PERSON_TOKEN_HEADER = "x-papaia-person-token"
PERSON_TOKEN = "{{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
GATEWAY_URLS = ("http://litellm:4000", "http://litellm:4000/v1")


class MemoryProfileError(Exception):
    """A secret of the profile cannot be used. The message names the file, never a value."""


def ensure_files(config_dir: Path, profiles: set[str] | frozenset[str] | list[str]) -> None:
    """The gateway's folder always exists (Compose must not make it as root). With the
    profile on, every secret lies in a file of its own, made once and never changed: the
    owner's password opened the database. With it off, the gateway's key is gone; it is the
    one secret that is made anew when the profile returns."""
    common.ensure_dir(config_dir / GATEWAY_DIR)
    os.chmod(config_dir / GATEWAY_DIR, 0o700)
    if PROFILE not in profiles:
        (config_dir / GATEWAY_KEY).unlink(missing_ok=True)
        return
    common.ensure_dir(config_dir / SECRETS_DIR)
    os.chmod(config_dir / SECRETS_DIR, 0o700)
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


def _with_token(entry: Any) -> Any:
    if not isinstance(entry, Mapping):
        return entry
    if str(entry.get("baseURL", "")).rstrip("/") not in GATEWAY_URLS:
        return entry
    kept = {k: v for k, v in (entry.get("headers") or {}).items()
            if str(k).lower() != PERSON_TOKEN_HEADER}
    return {**entry, "headers": {**kept, PERSON_TOKEN_HEADER: PERSON_TOKEN}}

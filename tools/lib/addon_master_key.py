"""Add-ons that call the model gateway with LiteLLM's master key. Transitional.

Add-ons released before agentgateway have no key of their own where they declare no model
needs: the operator enters LiteLLM's master key in their settings. agentgateway has no master
key, so while it serves the consumers it accepts that one value, and only

* while the settings of an active add-on hold it,
* for the embedding and reranking models, never for a conversation or speech,
* from inside the installation: not on the public address.

It is not judged by the data class, as at LiteLLM. `doctor` names the add-ons that hold it.
This module goes once those add-ons hold keys of their own.
"""

from __future__ import annotations

from pathlib import Path

from . import common, deployment, model_gateway

# The name of the entry in agentgateway's configuration and in model-guard's key file.
LABEL = "addon-shared-key"


def holders(config_dir: Path, key: str) -> list[str]:
    """The active add-ons whose settings hold `key`, sorted."""
    config_dir = Path(config_dir)
    found = []
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        name = str(entry.get("name") or "")
        if name and key in common.parse_env_file(config_dir / "addons" / name / ".env").values():
            found.append(name)
    return sorted(found)


def accepted(config_dir: Path) -> str | None:
    """The master key while an active add-on's settings hold it, else None."""
    key = model_gateway.master_key(config_dir)
    return key if key and holders(config_dir, key) else None

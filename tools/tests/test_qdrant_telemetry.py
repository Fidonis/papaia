"""Qdrant of the profile `rag` sends no usage statistics: its default is to report them."""

from __future__ import annotations

from pathlib import Path

import yaml

SRC = Path(__file__).resolve().parents[2] / "src"


def test_every_qdrant_service_of_the_core_turns_the_telemetry_off():
    services = {
        f"{path.parent.relative_to(SRC).as_posix()}:{name}": service.get("environment") or {}
        for path in SRC.rglob("docker-compose*.yml")
        for name, service in (yaml.safe_load(path.read_text("utf-8")).get("services") or {}).items()
        if str((service or {}).get("image", "")).startswith("qdrant/qdrant:")
    }

    assert "ai/rag:qdrant" in services
    # Quoted, as the Compose file format asks for booleans in `environment`.
    assert {env.get("QDRANT__TELEMETRY_DISABLED") for env in services.values()} == {"true"}

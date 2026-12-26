"""The rows papaia-memory writes for papaia-audit."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from papaia_memory.auth import Person

SERVICE = "papaia-memory"


def audit_row(person: Person | None, correlation_id: str, now: float, action: str, effect: str,
              entry: str | None = None, *, catalog: str, data_class: str,
              detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """Who did what to which entry, never its text. Without a person the service did it."""
    return {
        "format": "papaia.audit/1",
        "time": datetime.fromtimestamp(now, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "correlation_id": correlation_id,
        "writer": "papaia-memory/service",
        "role": "server",
        "sub": person.sub if person else SERVICE,
        "identity_kind": "person" if person else "service",
        "service_account": None if person else SERVICE,
        "azp": person.azp if person else SERVICE,
        "catalog_id": catalog,
        "operation": action,
        "effect": effect,
        "object_ref": {"type": "memory_entry", "id": entry} if entry else None,
        "data_class": data_class,
        "result": "allowed",
        "error_code": None,
        "detail": detail,
        "event": "operation",
    }

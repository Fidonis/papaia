"""The releases of the search server and the ingester the profile `rag` pins.

Settings, declarations and paths that a later release of qdrant-mcp-rbac or qdrant-ingest
reads are prepared before that release is pinned (Fidonis/papaia#864). The parts that would
change what the pinned release does, or that it would refuse, ask here which release the
checkout pins and take effect from that release on: the image tag in
`src/ai/rag/docker-compose.yml`, never what runs on a host.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

COMPOSE = Path("src") / "ai" / "rag" / "docker-compose.yml"
SEARCH_SERVICE = "qdrant-mcp"
INGEST_SERVICE = "qdrant-ingest"
# The model of the search server's personal collections (PERSONAL_EMBEDDING_MODEL of
# qdrant-mcp in the compose file): the gateway's local embedding alias. The override of
# lib/rag_network.py replaces it with the model behind the alias
# (model_gateway.personal_embedding_model).
PERSONAL_EMBEDDING_MODEL = "papaia-embed"
# The first release of the search server with personal collections, the class header on
# every embedding and the administrator's export and erasure of one person.
SEARCH_PERSONAL = (0, 7, 0)
# The first release of the ingester that names the class of the target collection in
# `x-papaia-data-class` on every embedding request.
INGEST_CLASS_HEADER = (1, 2, 0)

_TAG_RE = re.compile(r":v?(\d+)\.(\d+)\.(\d+)(?:@|\Z)")


def pinned_version(repo_root: Path, service: str) -> tuple[int, int, int] | None:
    """The release `service` of the profile's compose file pins, None when it names no
    image with a release tag or the file cannot be read."""
    try:
        doc = yaml.safe_load((Path(repo_root) / COMPOSE).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    services = doc.get("services") if isinstance(doc, dict) else None
    body = services.get(service) if isinstance(services, dict) else None
    image = body.get("image") if isinstance(body, dict) else None
    match = _TAG_RE.search(image) if isinstance(image, str) else None
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def at_least(repo_root: Path, service: str, release: tuple[int, int, int]) -> bool:
    """Whether the pinned release of `service` is `release` or later."""
    pinned = pinned_version(repo_root, service)
    return pinned is not None and pinned >= release

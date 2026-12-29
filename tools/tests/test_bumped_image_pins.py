"""The images moved in 1.10.0 keep both halves of their pin: the release the update
asked for and the form every core pin has (`<name>:<tag>@sha256:<digest>`, rotated logs).

Losing either half fails here: an update that drops the digest, a re-pin that falls
back to the older release, or a service that loses its log rotation while its image
line is rewritten."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

SRC = Path(__file__).resolve().parents[2] / "src"

# compose file, service -> the pinned reference
BUMPED = {
    ("ai/jinaai", "jina-reranker-api"): (
        "ghcr.io/fidonis/jina-reranker-api:0.1.4"
        "@sha256:b39f775baaa902f8447807cc977fc4e7e7f4e999cafb05142ff9fd5d7c5e1444"
    ),
    ("ai/librechat", "librechat"): (
        "ghcr.io/librechat-ai/librechat:v0.8.9"
        "@sha256:4a3967a47031c1fdba8302a6a341be7671101e40b617f7934ba25aac69fcea2b"
    ),
    ("ai/librechat", "librechat-ragapi"): (
        "ghcr.io/librechat-ai/librechat-rag-api-dev-lite:v0.10.0"
        "@sha256:903293fec42f214ecfd2f5ef927c2fb6c0e6c09ddbe4edfe6499a6fd510be72e"
    ),
    ("ai/litellm", "litellm"): (
        "ghcr.io/berriai/litellm:1.115.1"
        "@sha256:77a5829661ef3bcf03ba661ce9e59668ceaab6e1d1dc6dc52b14811209c43110"
    ),
    ("ai/rag", "qdrant"): (
        "qdrant/qdrant:v1.20.4"
        "@sha256:82ffd84c4e2fff9634e7d2ef1e48c17f397585e0f96e6d90362b95c89d8e6439"
    ),
    ("ai/rag", "qdrant-ingest"): (
        "ghcr.io/fidonis/qdrant-ingest:1.4.0"
        "@sha256:dc572bd343dd96916819cd1c6f788086906997e395c5d2070bbf9409c539bb70"
    ),
    ("ai/rag", "qdrant-ingest-tika"): (
        "docker.io/apache/tika:4.3.0-1-full"
        "@sha256:e1355a6497d8250d76e62ec7e71eb9e48f3c6a713b2130a5ca1dd85c61a30aff"
    ),
    ("ai/rag", "qdrant-ingest-docling"): (
        "quay.io/docling-project/docling-serve-cpu:v1.40.0"
        "@sha256:b41479e52136ae0d0d9aeb1fa68fcb49f022393b3b6472a080c3d7359c7052b6"
    ),
    ("services/firecrawl", "firecrawl"): (
        "ghcr.io/firecrawl/firecrawl:2.11.989"
        "@sha256:053461b2b10601404a3079ac3cc9270ac10b53a7613c749ae6ba94347c6b57ea"
    ),
}

# Published under moving tags only: pinned by digest with a recorded tag exception.
TAGLESS = {
    ("ai/mcp-firecrawl", "mcp-firecrawl"): (
        "ghcr.io/firecrawl/firecrawl-mcp-server"
        "@sha256:72c69efa530f45e41ddb4951169ae00c1c244b72130cfc8a62c46365e7ae2b1d"
    ),
}


def _service(directory: str, name: str) -> dict:
    document = yaml.safe_load((SRC / directory / "docker-compose.yml").read_text("utf-8"))
    return document["services"][name]


@pytest.mark.parametrize(("where", "ref"), sorted({**BUMPED, **TAGLESS}.items()))
def test_a_bumped_image_is_pinned_to_the_new_release_by_digest(where, ref):
    service = _service(*where)
    assert service["image"] == ref
    # The core's log rotation (BE-27) is part of every core service, bumped or not.
    assert service.get("logging", {}).get("driver") == "json-file", where


def test_the_tagless_pin_carries_a_tag_exception_for_its_digest():
    exceptions = yaml.safe_load(
        (SRC.parent / "compat" / "image-exceptions.yaml").read_text("utf-8")
    )["exceptions"]
    for ref in TAGLESS.values():
        name, digest = ref.split("@", 1)
        entries = [e for e in exceptions if e["image"] == name and e["digest"] == digest]
        assert len(entries) == 1
        assert entries[0]["rule"] == "tag" and entries[0]["reason"].strip()

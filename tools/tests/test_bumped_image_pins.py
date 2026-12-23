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
        "ghcr.io/librechat-ai/librechat-rag-api-dev-lite:v0.9.2"
        "@sha256:d26428698ca3cf06e51b9d35fabe3742def3d01fb1a7b0f101589053cf31b141"
    ),
    ("ai/litellm", "litellm"): (
        "ghcr.io/berriai/litellm:1.114.0"
        "@sha256:083269b7619034e75be8fbbd04aa05abadcdd509cc48b786338bd81bf5754ab4"
    ),
    ("ai/rag", "qdrant"): (
        "qdrant/qdrant:v1.20.3"
        "@sha256:688a2aad51c5d5321b475f797ba54d706c712988b80a20d4a56bc70b321f3649"
    ),
    ("ai/rag", "qdrant-ingest"): (
        "ghcr.io/fidonis/qdrant-ingest:1.4.0"
        "@sha256:dc572bd343dd96916819cd1c6f788086906997e395c5d2070bbf9409c539bb70"
    ),
    ("ai/rag", "qdrant-ingest-tika"): (
        "docker.io/apache/tika:4.2.0-1"
        "@sha256:b99f19c4fd76237dafe7d22f719b9bddfa9a449da687c597a41e2f6d9a595418"
    ),
    ("ai/rag", "qdrant-ingest-docling"): (
        "quay.io/docling-project/docling-serve-cpu:v1.40.0"
        "@sha256:b41479e52136ae0d0d9aeb1fa68fcb49f022393b3b6472a080c3d7359c7052b6"
    ),
    ("services/firecrawl", "firecrawl"): (
        "ghcr.io/firecrawl/firecrawl:2.11.972"
        "@sha256:fd488d66802e5ff7d0fcdc7e13dee868e0caf433c023bcb7e2a7b3cd242f2ad7"
    ),
}

# Published under moving tags only: pinned by digest with a recorded tag exception.
TAGLESS = {
    ("ai/mcp-firecrawl", "mcp-firecrawl"): (
        "ghcr.io/firecrawl/firecrawl-mcp-server"
        "@sha256:fb9c5e275afcdbea2342f2c628a2e10a578588c80506e149b3b6a1ff4cb98e19"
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

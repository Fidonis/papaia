"""The chat asks Firecrawl for the API version the shipped image serves.

LibreChat builds the address of a page request from `webSearch.firecrawlVersion`. The
Firecrawl 2.x image answers `/v2/scrape` and has no `/v1/scrape`, so with `v1` every page
of a web search ended with HTTP 404 and only the hit list reached the model. v2 also refuses
a request that holds an option it does not know (HTTP 400), and LibreChat sends every entry
of `webSearch.firecrawlOptions` as it stands.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

SRC = Path(__file__).resolve().parents[2] / "src"
CHAT = SRC / "ai" / "librechat"


# The options LibreChat 0.8.9 can send with which /v2/scrape of Firecrawl 2.11.989 returns a
# page. It refuses parsePDF, storeInCache, maxAge and changeTrackingOptions (HTTP 400), and
# with location a self-hosted Firecrawl finds no engine (HTTP 500).
V2_OPTIONS = {
    "formats",
    "includeTags",
    "excludeTags",
    "headers",
    "waitFor",
    "timeout",
    "mobile",
    "skipTlsVerification",
    "blockAds",
    "removeBase64Images",
    "zeroDataRetention",
    "onlyMainContent",
}


def _firecrawl_major() -> str:
    compose = yaml.safe_load(
        (SRC / "services" / "firecrawl" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    images = [service.get("image", "") for service in compose["services"].values()]
    majors = {
        match.group(1)
        for image in images
        if (match := re.match(r"ghcr\.io/firecrawl/firecrawl:(\d+)\.", image))
    }
    assert len(majors) == 1, images
    return majors.pop()


def test_the_chat_uses_the_api_of_the_shipped_firecrawl():
    """A literal, not a `${VAR}`: installations made before carry FIRECRAWL_VERSION=v1."""
    config = yaml.safe_load((CHAT / "librechat.yaml").read_text(encoding="utf-8"))
    assert config["webSearch"].get("firecrawlVersion") == f"v{_firecrawl_major()}"


def test_the_chat_sends_only_options_api_v2_takes():
    config = yaml.safe_load((CHAT / "librechat.yaml").read_text(encoding="utf-8"))
    assert set(config["webSearch"]["firecrawlOptions"]) <= V2_OPTIONS


def test_the_environment_offers_no_second_place_for_the_version():
    lines = (CHAT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert not [line for line in lines if line.startswith("FIRECRAWL_VERSION=")]

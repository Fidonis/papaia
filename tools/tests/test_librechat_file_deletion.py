"""Persons can delete their files of the file search in the chat.

LibreChat 0.8.9 refuses to delete such a file unless `fileConfig` in librechat.yaml sets
both `retainedFileCleanup` and `vectorOwnershipTrackingStart`. The second is the time from
which on every LibreChat that wrote to the database recorded who owns the stored text
sections; LibreChat accepts it only as text in this form, never as a YAML date, and only
once it has passed. Checked on the rendered file, with and without an overlay.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import render_core

REPO = Path(__file__).resolve().parents[2]
LIBRECHAT = "ai/librechat/librechat.yaml"
OVERLAY = "fileConfig:\n  serverFileSizeLimit: 50\n  stt:\n    supportedMimeTypes: ['audio/aac']\n"


@pytest.fixture
def rendered(config_dir):
    def render(overlay: str | None = None) -> dict:
        text = render_core.preview(config_dir, REPO, LIBRECHAT, overlay)["preview"]
        return yaml.safe_load(text)["fileConfig"]

    return render


def test_the_rendered_file_lets_a_person_delete_a_file(rendered):
    config = rendered()
    assert config["retainedFileCleanup"] is True
    start = config["vectorOwnershipTrackingStart"]
    assert isinstance(start, str), "a YAML date instead of text: LibreChat rejects the file"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", start)
    assert datetime.fromisoformat(start) < datetime.now(tz=timezone.utc)


def test_an_overlay_for_uploads_keeps_the_settings(rendered):
    shipped, config = rendered(), rendered(OVERLAY)
    assert config["serverFileSizeLimit"] == 50
    for key in ("retainedFileCleanup", "vectorOwnershipTrackingStart"):
        assert config[key] == shipped[key]

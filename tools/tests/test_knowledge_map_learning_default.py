"""The knowledge map keeps no question texts unless the operator asks for it.

Masking covers mail addresses, phone numbers, IBAN-like strings and long digit runs, not
names, so `KM_LEARNING_MODE` defaults to `off` (papaia-knowledge-map 0.3.1 keeps no need or
domain text then). An operator who wants the suggestions that need question texts sets
`aggregate` or `full` themselves.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src" / "ai" / "knowledge-map"


def test_the_compose_default_is_off():
    compose = yaml.safe_load((SRC / "docker-compose.yml").read_text(encoding="utf-8"))
    env = compose["services"]["knowledge-map-mcp"]["environment"]
    assert env["KM_LEARNING_MODE"] == "${KM_LEARNING_MODE:-off}"


def test_the_example_file_says_off_is_the_default_and_names_the_switch():
    text = (SRC / ".env.example").read_text(encoding="utf-8")
    assert "# KM_LEARNING_MODE=off" in text
    assert "# KM_LEARNING_MODE=aggregate" not in text
    assert "NOT for names" in text
    assert "set KM_LEARNING_MODE=aggregate" in text


def test_the_documentation_names_what_stops_and_how_to_switch_it_on():
    guide = (REPO / "docs" / "knowledge-map.md").read_text(encoding="utf-8")
    assert "- `off` (default)" in guide and "- `aggregate` —" in guide
    text = " ".join(guide.split())  # the sentences, however the lines break
    assert "list of unanswered questions" in text
    assert "set `KM_LEARNING_MODE=aggregate`" in text
    assert "names in questions can be stored" in text
    assert "rm -f /telemetry/routing-*.jsonl" in text


def test_the_documentation_does_not_promise_more_than_the_mode_does():
    text = " ".join((REPO / "docs" / "knowledge-map.md").read_text(encoding="utf-8").split())
    # The server builds these from abstention codes and role hashes alone.
    assert "need no text: source-of-truth decisions and declarations for undeclared" in text
    # The mode acts at write time, so earlier texts keep showing until they are gone.
    assert "still show in the list of unanswered questions" in text
    # Role hash and full time stamp remain, so `off` is no exception.
    assert "personal data in every mode, `off` included" in text


def test_the_change_is_in_the_changelog_and_the_change_manifest():
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "records no question texts by default" in changelog
    manifest = yaml.safe_load((REPO / "changes" / "1.16.0.yaml").read_text(encoding="utf-8"))
    (entry,) = [e for e in manifest["entries"] if e["id"] == "core.knowledge-map-learning-off"]
    assert entry["kind"] == "info" and entry["applies_to"] == {"profiles": ["knowledge-map"]}

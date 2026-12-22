"""The ingester reaches the event receiver of papaia Flow (ADR 0048 decision 15).

A core profile sends events like an add-on (docs/events.md, `CORE_SENDS`). Flow receives
them at its relay `flow-link-in`, which sits on Flow's internal network
`papaia-papaia-flow-modules`. While the send of `rag` counts, the core override of the
receiving add-on puts `qdrant-ingest` on exactly that network: not on Flow's app network,
not on its egress network, nothing else of the profile.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import events, gen_override

FLOW = {
    "name": "papaia-flow",
    "networks": {
        "app_network": "${PAPAIA_PROJECT:-papaia}-papaia-flow-net",
        "egress": {"network": "${PAPAIA_PROJECT:-papaia}-papaia-flow-egress", "allow": []},
    },
    "exposes": [{"id": "flow.runs", "kind": "rest",
                 "address": {"service": "flow-module-relay", "port": 8080}}],
    "events": {
        "receive": {
            "address": {"service": "flow-link-in", "port": 8446},
            "path": "/links/{entry_slug}/events",
            "secret_env_prefix": "FLOW_EVENT_SECRET_",
        }
    },
}
FLOW_COMPOSE = {
    "services": {
        "flow-link-in": {"image": "x", "networks": ["app", "flow-link-in", "flow-modules"]},
        "flow-module-relay": {"image": "x", "networks": ["flow-relay", "flow-modules"]},
        "flow-egress": {"image": "x", "networks": ["flow-outside"]},
    },
    "networks": {
        "app": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-net"},
        "flow-link-in": {"internal": True},
        "flow-relay": {"internal": True},
        "flow-modules": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-modules",
                         "internal": True},
        "flow-outside": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-egress",
                         "internal": True},
    },
}
MODULES = "papaia-papaia-flow-modules"


def _install(tmp_path: Path, manifest: dict = FLOW, compose: dict = FLOW_COMPOSE):
    config_dir, repo_root = tmp_path / "config", tmp_path / "repo"
    (config_dir / "overrides").mkdir(parents=True)
    repo_root.mkdir()
    (config_dir / ".env").write_text("COMPOSE_PROFILES=rag\nPAPAIA_PROJECT=papaia\n")
    folder = tmp_path / "addons" / "papaia-flow"
    folder.mkdir(parents=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    (folder / "docker-compose.yml").write_text(yaml.safe_dump(compose))
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(
        {"addons": [{"name": "papaia-flow", "path": str(folder), "active": True}]}
    ))
    return config_dir, repo_root


@pytest.fixture
def sending(monkeypatch):
    """The send of `rag` counts (its entry `qdrant.ingest` declared with events)."""
    monkeypatch.setattr(
        events, "core_sends", lambda c, r: ([events.CORE_SENDS["rag"]], [])
    )


def _override(config_dir: Path) -> dict | None:
    path = gen_override.override_path(config_dir, "papaia-flow")
    return yaml.safe_load(path.read_text()) if path.is_file() else None


def test_the_ingester_joins_the_network_of_flows_receiver(tmp_path, sending):
    config_dir, repo_root = _install(tmp_path)

    assert gen_override.core_event_dockings(config_dir, repo_root) == {
        "papaia-flow": [("qdrant-ingest", MODULES)]
    }
    gen_override.refresh_addon_joins(config_dir, repo_root)

    override = _override(config_dir)
    assert override["services"] == {"qdrant-ingest": {"networks": [MODULES]}}
    assert override["networks"] == {MODULES: {"external": True}}
    assert gen_override.attached_services(
        gen_override.override_path(config_dir, "papaia-flow")
    ) == ["qdrant-ingest"]


def test_no_docking_while_the_send_does_not_count(tmp_path):
    # Today: the entry qdrant.ingest declares no events yet (Fidonis/papaia#868).
    config_dir, repo_root = _install(tmp_path)

    assert gen_override.core_event_dockings(config_dir, repo_root) == {}
    gen_override.refresh_addon_joins(config_dir, repo_root)

    assert _override(config_dir) is None


def test_a_receiver_only_on_unnamed_or_routed_networks_gets_no_docking(tmp_path, sending):
    compose = yaml.safe_load(yaml.safe_dump(FLOW_COMPOSE))
    compose["services"]["flow-link-in"]["networks"] = ["app", "flow-link-in"]
    config_dir, repo_root = _install(tmp_path, compose=compose)

    assert gen_override.core_event_dockings(config_dir, repo_root) == {}


def test_a_receiver_without_an_own_address_gets_no_docking(tmp_path, sending):
    manifest = {**FLOW, "events": {"receive": {
        "entry": "flow.runs", "path": "/x/{entry_slug}", "secret_env_prefix": "FLOW_X_",
    }}}
    config_dir, repo_root = _install(tmp_path, manifest=manifest)

    assert gen_override.core_event_dockings(config_dir, repo_root) == {}

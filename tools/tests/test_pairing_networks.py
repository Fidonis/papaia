"""Core services join the add-on networks their confirmed pairings reach (lib/gen_override.py).

A pairing lets a core client exchange a token for an add-on's audience; the client's
service then has to reach the add-on's server. `addon start` used to recreate only the core
services the manifest attaches, so a pairing confirmed later (`papaia-me -> mcp-paperless`)
left me-web outside the add-on's network until a container was recreated by hand, and a
service recreated without the override files lost its networks.

Now the add-on's core override (`overrides/docker-compose.<add-on>.override.yml`) also
names the service of every pairing the realm sync counts, written at every render and again
by the realm sync's commands (`addon-core-joins`), so `docker compose up` with the core's
override files puts the service on the network and a revoked pairing takes it off.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import cli, gen_override
from lib import realm_sync as rs

PAPERLESS = {
    "name": "paperless",
    "networks": {
        "app_network": "papaia-paperless-net",
        "attach": ["nginx-proxy-manager", "librechat"],
    },
    "exposes": [{"id": "paperless.mcp", "kind": "mcp", "audience": "mcp-paperless"}],
}
PAPERLESS_COMPOSE = {"services": {"paperless": {"image": "x"}, "paperless-mcp": {"image": "x"}}}
# An add-on whose manifest attaches no core service: only a pairing puts one on its network.
WIKI = {
    "name": "wiki",
    "networks": {"app_network": "papaia-wiki-net"},
    "exposes": [{"id": "wiki.mcp", "kind": "mcp", "audience": "mcp-wiki"}],
}
WIKI_COMPOSE = {"services": {"wiki-mcp": {"image": "x"}}}

ME = ("papaia-me", "mcp-paperless", ["r"], "confirmed")


def _install(tmp_path: Path, profiles: str = "me,work") -> tuple[Path, Path]:
    config_dir, repo_root = tmp_path / "config", tmp_path / "repo"
    (config_dir / "overrides").mkdir(parents=True)
    repo_root.mkdir()
    (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    entries = []
    for manifest, compose in ((PAPERLESS, PAPERLESS_COMPOSE), (WIKI, WIKI_COMPOSE)):
        folder = tmp_path / "addons" / manifest["name"]
        folder.mkdir(parents=True)
        (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
        (folder / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
        entries.append({"name": manifest["name"], "path": str(folder), "active": True})
    (config_dir / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": entries}), encoding="utf-8"
    )
    return config_dir, repo_root


def _pair(config_dir: Path, *rows) -> None:
    path = rs.pairings_path(config_dir)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    doc = {
        "format": rs.PAIRINGS_FORMAT,
        "pairings": [
            {"client": c, "audience": a, "effects": e, "state": s, **(extra[0] if extra else {})}
            for c, a, e, s, *extra in rows
        ],
    }
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    path.chmod(0o600)


def _override(config_dir: Path, name: str) -> dict | None:
    path = gen_override.override_path(config_dir, name)
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None


def _render(config_dir: Path, repo_root: Path) -> None:
    gen_override.refresh_addon_joins(config_dir, repo_root)


@pytest.fixture(autouse=True)
def _four_eyes_off(monkeypatch):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda config_dir: True)


def test_a_confirmed_pairing_puts_me_web_on_the_front_network_of_paperless(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ME)

    _render(config_dir, repo_root)

    override = _override(config_dir, "paperless")
    # Paperless takes the person from a header: like the chat service, Mein Bereich reaches
    # its MCP server over the front network and never joins the Paperless network itself.
    assert override["services"]["me-web"] == {"networks": ["papaia-paperless-front"]}
    assert override["services"]["nginx-proxy-manager"] == {"networks": ["papaia-paperless-net"]}
    assert override["networks"]["papaia-paperless-front"] == {"external": True}


def test_without_a_pairing_me_web_stays_off_the_network(tmp_path):
    config_dir, repo_root = _install(tmp_path)

    _render(config_dir, repo_root)

    assert "me-web" not in _override(config_dir, "paperless")["services"]
    assert _override(config_dir, "wiki") is None


def test_a_revoked_pairing_drops_the_join_on_the_next_render(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ME, ("papaia-work", "mcp-wiki", ["r"], "confirmed"))
    _render(config_dir, repo_root)
    assert "me-web" in _override(config_dir, "paperless")["services"]
    assert _override(config_dir, "wiki")["services"] == {
        "papaia-work-bff": {"networks": ["papaia-wiki-net"]}
    }

    _pair(config_dir)
    _render(config_dir, repo_root)

    assert "me-web" not in _override(config_dir, "paperless")["services"]
    # Nothing else attaches a core service to the wiki: its override goes altogether.
    assert not gen_override.override_path(config_dir, "wiki").exists()


def test_the_workplace_joins_the_app_network_of_an_addon_without_a_front(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ("papaia-work", "mcp-wiki", ["r"], "confirmed"))

    _render(config_dir, repo_root)

    assert _override(config_dir, "wiki") == {
        "services": {"papaia-work-bff": {"networks": ["papaia-wiki-net"]}},
        "networks": {"papaia-wiki-net": {"external": True}},
    }


def test_a_pending_pairing_joins_nothing(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ("papaia-me", "mcp-paperless", ["r"], "pending"))

    _render(config_dir, repo_root)

    assert "me-web" not in _override(config_dir, "paperless")["services"]


def test_a_self_approved_write_pairing_joins_only_while_self_approval_counts(
    tmp_path, monkeypatch
):
    # Whatever the audience's data class (the synthetic Paperless declares none; ADR 0047).
    config_dir, repo_root = _install(tmp_path)
    alone = {"requested_by": "host:anna", "confirmed_by": "host:anna"}
    _pair(config_dir, ("papaia-me", "mcp-paperless", ["r", "w"], "confirmed", alone))

    _render(config_dir, repo_root)
    assert "me-web" in _override(config_dir, "paperless")["services"]

    # Once four eyes is in effect the realm sync sets the pairing back, and so does the
    # network.
    monkeypatch.setattr(rs, "self_approval_allowed", lambda config_dir: False)
    _render(config_dir, repo_root)
    assert "me-web" not in _override(config_dir, "paperless")["services"]


def test_a_client_whose_profile_is_off_joins_nothing(tmp_path):
    config_dir, repo_root = _install(tmp_path, profiles="work")
    _pair(config_dir, ME)

    _render(config_dir, repo_root)

    assert "me-web" not in _override(config_dir, "paperless")["services"]


def test_a_pairing_with_an_inactive_addon_joins_nothing(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    doc = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    doc["addons"][1]["active"] = False
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    _pair(config_dir, ("papaia-work", "mcp-wiki", ["r"], "confirmed"))

    assert gen_override.paired_services(config_dir, repo_root) == {}


def test_an_unreadable_pairings_file_joins_nothing_and_the_render_goes_on(tmp_path, capsys):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ME)
    rs.pairings_path(config_dir).chmod(0o666)

    _render(config_dir, repo_root)

    assert "me-web" not in _override(config_dir, "paperless")["services"]
    assert "the pairings cannot be read" in capsys.readouterr().err


def test_the_refresh_names_the_services_before_and_after(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ("papaia-work", "mcp-wiki", ["r"], "confirmed"))
    _render(config_dir, repo_root)

    _pair(config_dir, ME)
    services = gen_override.refresh_addon_joins(config_dir, repo_root)

    # The workplace leaves the wiki's network and me-web joins Paperless' front: both are
    # named, so `up` recreates each of them that runs.
    assert services == ["nginx-proxy-manager", "librechat", "me-web", "papaia-work-bff"]


def test_the_render_writes_the_pairing_joins_too(tmp_path, monkeypatch):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ME)
    calls: list[tuple] = []
    real = gen_override.generate_override

    def spy(manifest, config_dir, addon_path=None, paired=(), docked=()):
        calls.append((manifest["name"], tuple(paired)))
        return real(manifest, config_dir, addon_path, paired, docked)

    monkeypatch.setattr(gen_override, "generate_override", spy)
    gen_override.generate_overrides(config_dir, repo_root)

    assert ("paperless", ("me-web",)) in calls
    assert "me-web" in _override(config_dir, "paperless")["services"]


def test_the_command_prints_the_services(tmp_path, capsys):
    config_dir, repo_root = _install(tmp_path)
    _pair(config_dir, ME)

    rc = cli.main(
        ["--repo-root", str(repo_root), "--config-dir", str(config_dir), "addon-core-joins"]
    )

    assert rc == 0
    assert capsys.readouterr().out.split() == ["nginx-proxy-manager", "librechat", "me-web"]


# ── a core server on the network of the add-on whose client is paired with it ─────────
# The search server and the ingester of `rag` have no TLS listener; papaia Flow sends a
# person's token only over TLS. Their TLS bridges join Flow's network once
# `flow-engine -> mcp-qdrant` or `-> mcp-qdrant-ingest` counts (ADR 0048 decision 14); the
# plain servers never do.

FLOW = {"name": "papaia-flow", "networks": {"app_network": "papaia-papaia-flow-net"}}
FLOW_ENGINE = ("flow-engine", "mcp-qdrant", ["r"], "confirmed")
FLOW_LINK = "papaia-papaia-flow-p-link"
FLOW_COMPOSE = {
    "services": {"flow-api": {"image": "x"}, "flow-ingress": {"image": "x"}},
    "networks": {
        "flow-p-link": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link", "internal": True}
    },
}


def _install_flow(tmp_path: Path, profiles: str = "rag") -> tuple[Path, Path]:
    config_dir, repo_root = _install(tmp_path, profiles)
    folder = tmp_path / "addons" / "papaia-flow"
    folder.mkdir(parents=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(FLOW), encoding="utf-8")
    (folder / "docker-compose.yml").write_text(yaml.safe_dump(FLOW_COMPOSE), encoding="utf-8")
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    deployed["addons"].append({"name": "papaia-flow", "path": str(folder), "active": True})
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")
    return config_dir, repo_root


def test_a_counted_flow_pairing_puts_the_search_bridge_on_flows_link_network(tmp_path):
    # Flow sends a person's token from provider-link, which is on flow-p-link alone
    # (Fidonis/papaia-flow#69): the bridge joins that network, not Flow's app network.
    config_dir, repo_root = _install_flow(tmp_path)
    _pair(config_dir, FLOW_ENGINE)

    _render(config_dir, repo_root)

    override = _override(config_dir, "papaia-flow")
    assert override["services"] == {
        "qdrant-mcp-tls": {"networks": ["papaia-papaia-flow-p-link"]}
    }
    assert override["networks"] == {"papaia-papaia-flow-p-link": {"external": True}}
    assert _override(config_dir, "paperless")["services"].keys() == {
        "nginx-proxy-manager", "librechat",
    }


def test_a_counted_flow_pairing_with_the_ingester_puts_its_bridge_on_flows_link_network(
    tmp_path,
):
    # The ingester's tool server has no TLS listener either (Fidonis/papaia#868): its own
    # bridge joins the same network for `flow-engine -> mcp-qdrant-ingest`, and only that one.
    config_dir, repo_root = _install_flow(tmp_path)
    _pair(config_dir, ("flow-engine", "mcp-qdrant-ingest", ["r"], "confirmed"))

    _render(config_dir, repo_root)

    override = _override(config_dir, "papaia-flow")
    assert override["services"] == {
        "qdrant-ingest-tls": {"networks": ["papaia-papaia-flow-p-link"]}
    }
    assert override["networks"] == {"papaia-papaia-flow-p-link": {"external": True}}


@pytest.mark.parametrize(
    ("profiles", "row"),
    [
        ("rag", ("flow-engine", "mcp-qdrant", ["r"], "pending")),
        ("me", FLOW_ENGINE),  # the search server does not run
    ],
)
def test_no_bridge_without_a_counted_pairing_or_without_rag(tmp_path, profiles, row):
    config_dir, repo_root = _install_flow(tmp_path, profiles)
    _pair(config_dir, row)

    _render(config_dir, repo_root)

    assert _override(config_dir, "papaia-flow") is None


def test_the_bridge_leaves_flows_network_when_the_pairing_goes(tmp_path):
    config_dir, repo_root = _install_flow(tmp_path)
    _pair(config_dir, FLOW_ENGINE)
    _render(config_dir, repo_root)
    _pair(config_dir)

    _render(config_dir, repo_root)

    assert _override(config_dir, "papaia-flow") is None


# ── distributed: the bridge joins only the network of an add-on on its own node ──────
# The profile `rag` runs on the controller; Flow's network exists on Flow's node only
# (ADR 0048 decision 18).

TWO_NODES = {
    "mode": "distributed",
    "controller": "hub",
    "nodes": {"hub": {"address": "10.0.0.1", "executor": "local"}, "edge": {"address": "e"}},
}


def _place_flow(config_dir: Path, node: str | None) -> None:
    path = config_dir / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["topology"] = TWO_NODES
    for addon in deployed["addons"]:
        if addon["name"] == "papaia-flow" and node:
            addon["node"] = node
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")


def test_distributed_flow_on_the_controller_gets_the_bridge(tmp_path):
    config_dir, repo_root = _install_flow(tmp_path)
    _place_flow(config_dir, None)
    _pair(config_dir, FLOW_ENGINE)

    assert gen_override.paired_services(config_dir, repo_root) == {
        "papaia-flow": ["qdrant-mcp-tls"]
    }


def test_distributed_flow_on_another_node_gets_the_bridge_over_the_link(tmp_path, capsys):
    """The join is the same; the link carries it (lib/addon_link.py, ADR 0062)."""
    config_dir, repo_root = _install_flow(tmp_path)
    _place_flow(config_dir, "edge")
    _pair(config_dir, FLOW_ENGINE)

    assert gen_override.paired_services(config_dir, repo_root) == {
        "papaia-flow": ["qdrant-mcp-tls"]
    }
    assert capsys.readouterr().err == ""


def test_the_link_network_follows_the_project_name(tmp_path):
    config_dir, repo_root = _install_flow(tmp_path)
    env = config_dir / ".env"
    env.write_text(env.read_text(encoding="utf-8") + "PAPAIA_PROJECT=acme\n", encoding="utf-8")
    _pair(config_dir, FLOW_ENGINE)

    _render(config_dir, repo_root)

    override = _override(config_dir, "papaia-flow")
    assert override["services"]["qdrant-mcp-tls"] == {"networks": ["acme-papaia-flow-p-link"]}


def test_the_managers_bridge_joins_flows_link_network_beside_the_others(tmp_path, monkeypatch):
    # rag.uploads takes a person's token as well, so the manager has a TLS bridge of its own
    # (Fidonis/papaia#952); the manager itself joins no network of Flow.
    from tests.test_manager_api import AUDIENCE, _registered_snapshot

    _registered_snapshot(tmp_path, monkeypatch)
    config_dir, repo_root = _install_flow(tmp_path, "rag,manager")
    _pair(
        config_dir,
        FLOW_ENGINE,
        ("flow-engine", AUDIENCE, ["w"], "confirmed",
         {"requested_by": "host:anna", "confirmed_by": "host:bert"}),
    )

    _render(config_dir, repo_root)

    override = _override(config_dir, "papaia-flow")
    assert override["services"] == {
        "qdrant-mcp-tls": {"networks": ["papaia-papaia-flow-p-link"]},
        "manager-tls": {"networks": ["papaia-papaia-flow-p-link"]},
    }
    assert override["networks"] == {"papaia-papaia-flow-p-link": {"external": True}}


def test_a_flow_without_the_link_network_keeps_its_other_joins(tmp_path, monkeypatch, capsys):
    # An add-on release that has not named the network: a join of a network nothing creates
    # would leave the whole override out of `up`.
    from tests.test_manager_api import AUDIENCE, _registered_snapshot

    _registered_snapshot(tmp_path, monkeypatch)
    config_dir, repo_root = _install_flow(tmp_path, "rag,manager")
    (tmp_path / "addons" / "papaia-flow" / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"flow-api": {"image": "x"}}}), encoding="utf-8"
    )
    (tmp_path / "addons" / "papaia-flow" / "papaia-app.yaml").write_text(
        yaml.safe_dump(FLOW | {"networks": FLOW["networks"] | {"attach": ["librechat"]}}),
        encoding="utf-8",
    )
    _pair(
        config_dir,
        FLOW_ENGINE,
        ("flow-engine", AUDIENCE, ["w"], "confirmed",
         {"requested_by": "host:anna", "confirmed_by": "host:bert"}),
    )

    _render(config_dir, repo_root)

    override = _override(config_dir, "papaia-flow")
    assert override["services"] == {"librechat": {"networks": ["papaia-papaia-flow-net"]}}
    assert set(override["networks"]) == {"papaia-papaia-flow-net"}
    assert f"creates no network {FLOW_LINK}" in capsys.readouterr().err


def test_the_start_counts_flows_link_network_before_flow_runs(tmp_path, capsys):
    # `start` chooses the core's overrides before the add-ons are up: a network it does not
    # count as coming leaves the whole override of the add-on out of that `up`.
    config_dir, repo_root = _install_flow(tmp_path)

    rc = cli.main(
        ["--repo-root", str(repo_root), "--config-dir", str(config_dir), "addon-networks"]
    )

    assert rc == 0
    assert FLOW_LINK in capsys.readouterr().out.split()

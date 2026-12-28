"""A distributed start removes what a switched-off profile left running on each node.

On one host, `start` removes the containers of core services whose profiles are all off
(lib/sh/lifecycle.sh, _remove_inactive_core_services): `up` leaves them alone because the
service is still declared. In a distributed installation `start` names the services it
starts on each node, so the containers of a profile switched off since the last start kept
running there. A whole start (no --profiles) now asks every node it starts to remove them
(`compose-prune`), before the core services come up. Their volumes stay.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from install_helpers import Installation, run_cli
from test_cluster import fake_cluster, ups
from test_node_shell import controller_ctx, run
from test_topology import FULL, dmz_split, write_topology

from lib import cluster, node_shell


@pytest.fixture
def distributed(tmp_path: Path) -> Installation:
    """The dmz-split installation of test_cluster, its node bundles rendered."""
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    write_topology(inst.config, dmz_split())
    run_cli(inst.repo, inst.config, "render")
    return inst


def _prunes(log) -> list[str]:
    return [node for node, cmd in log if node != "push" and cmd[0] == "compose-prune"]


def test_a_whole_start_prunes_every_node_before_the_core_comes_up(distributed, monkeypatch):
    found, log = fake_cluster(distributed, monkeypatch)

    assert cluster.start(found) == 0

    assert _prunes(log) == ["internal", "edge"]
    commands = [(n, c) for n, c in log if n != "push"]
    first_core = next(
        i for i, (_n, c) in enumerate(commands) if c[0] == "compose-up" and c[1] != "link-gateway"
    )
    last_prune = max(i for i, (_n, c) in enumerate(commands) if c[0] == "compose-prune")
    assert last_prune < first_core


def test_a_start_of_some_profiles_leaves_the_others_alone(distributed, monkeypatch):
    found, log = fake_cluster(distributed, monkeypatch)

    assert cluster.start(found, profiles=["librechat"]) == 0

    assert _prunes(log) == []


def test_a_start_of_one_node_prunes_that_node_only(distributed, monkeypatch):
    found, log = fake_cluster(distributed, monkeypatch)

    assert cluster.start(found, node="internal") == 0

    assert _prunes(log) == ["internal"]


def test_a_prune_that_fails_only_warns(distributed, monkeypatch, capsys):
    found, log = fake_cluster(distributed, monkeypatch, edge={"fail": {"compose-prune"}})

    assert cluster.start(found) == 0

    err = capsys.readouterr().err
    assert "WARNING: node 'edge': the containers of services that no longer run there" in err
    assert ("edge", ["nginx"]) in ups(log)


# ─────────────────────────────────────────────────────────────────────────
# the node's verb
# ─────────────────────────────────────────────────────────────────────────


def _listings(monkeypatch, *, declared, active, running):
    seen: list[tuple[list[str], dict | None]] = []

    def listing(argv, env=None):
        seen.append((list(argv), env))
        tail = argv[argv.index("--env-file") + 2:]
        if tail == ["config", "--profiles"]:
            return declared
        if tail == ["config", "--services"]:
            return active
        if tail[0] == "ps":
            return running
        raise AssertionError(tail)

    monkeypatch.setattr(node_shell, "_listing", listing)
    return seen


def test_the_node_removes_what_is_not_on_and_keeps_the_volumes(distributed, monkeypatch, capsys):
    seen = _listings(
        monkeypatch,
        declared=["keycloak", "librechat", "litellm"],
        active=["keycloak", "keycloak-postgres"],
        running=["keycloak", "librechat", "librechat-mongodb", "librechat", "keycloak-postgres"],
    )
    ctx = controller_ctx(distributed, "edge")

    assert run(ctx, "compose-prune") == 0

    argv = ctx.run.calls[-1]
    rm = argv.index("rm")
    assert argv[rm:] == ["rm", "--stop", "--force", "librechat", "librechat-mongodb"]
    assert "-v" not in argv and "--volumes" not in argv
    # The listing of the containers and the removal see every declared profile.
    ps_env = next(env for a, env in seen if "ps" in a)
    assert ps_env is not None and ps_env["COMPOSE_PROFILES"] == "keycloak,librechat,litellm"
    out = capsys.readouterr().out
    assert "no longer run on node 'edge'" in out
    assert "librechat librechat-mongodb; their volumes are kept" in out


def test_the_node_removes_nothing_when_everything_runs_as_it_should(distributed, monkeypatch):
    _listings(
        monkeypatch,
        declared=["keycloak"],
        active=["keycloak", "keycloak-postgres"],
        running=["keycloak", "keycloak-postgres"],
    )
    ctx = controller_ctx(distributed, "edge")

    assert run(ctx, "compose-prune") == 0
    assert ctx.run.calls == []


def test_the_verb_takes_no_arguments(distributed):
    ctx = controller_ctx(distributed, "edge")

    assert run(ctx, "compose-prune librechat") == 2
    assert ctx.run.calls == []


def test_a_listing_that_fails_fails_the_verb(distributed, monkeypatch, capsys):
    def broken(argv, env=None):
        raise node_shell.Failed("cannot connect to the Docker daemon")

    monkeypatch.setattr(node_shell, "_listing", broken)
    ctx = controller_ctx(distributed, "edge")

    assert run(ctx, "compose-prune") != 0
    assert "cannot connect to the Docker daemon" in capsys.readouterr().err
    assert ctx.run.calls == []


def test_a_listing_reads_what_the_command_prints(tmp_path):
    script = tmp_path / "list.sh"
    script.write_text("printf 'librechat\\n\\n  searxng  \\n'\n", encoding="utf-8")

    assert node_shell._listing(["sh", str(script)]) == ["librechat", "searxng"]


def test_a_listing_that_exits_non_zero_raises(tmp_path):
    with pytest.raises(node_shell.Failed, match=r"exit 3"):
        node_shell._listing(["sh", "-c", "exit 3"])


def test_a_listing_of_a_missing_program_raises():
    with pytest.raises(node_shell.Failed, match="not found on this node"):
        node_shell._listing(["papaia-no-such-program"])


# ─────────────────────────────────────────────────────────────────────────
# the model gateway that is switched off
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("profiles", [None, ["librechat"]])
def test_a_gateway_that_cannot_be_removed_stops_the_start(
        distributed, monkeypatch, capsys, profiles):
    found, log = fake_cluster(distributed, monkeypatch, edge={"fail": {"gateway-prune"}})

    assert cluster.start(found, profiles=profiles) == 3

    assert "node 'edge': the model gateway that is switched off" in capsys.readouterr().err
    started = [cmd for node, cmd in log if node != "push" and cmd[0] == "compose-up"]
    assert all(cmd[1] == "link-gateway" or cmd[1].startswith("addon:") for cmd in started)


def test_the_node_removes_only_the_gateway_that_is_switched_off(distributed, monkeypatch):
    _listings(
        monkeypatch,
        declared=["agentgateway", "librechat", "litellm"],
        active=["agentgateway", "agentgateway-db"],
        running=["agentgateway", "librechat", "litellm", "litellm-db"],
    )
    ctx = controller_ctx(distributed, "edge")

    assert run(ctx, "gateway-prune") == 0

    argv = ctx.run.calls[-1]
    assert argv[argv.index("rm"):] == ["rm", "--stop", "--force", "litellm"]

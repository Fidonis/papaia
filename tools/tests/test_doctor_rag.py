"""`papaia-ctl doctor rag`: the checks of the profile rag (docs/rag.md)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import doctor
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]


class Docker:
    """Answers `docker inspect` (the networks of a container) and `docker network
    inspect` (whether a network is internal) from two tables."""

    def __init__(self, attached: dict[str, list[str]], internal: dict[str, bool]):
        self.attached = attached
        self.internal = internal
        self.calls: list[list[str]] = []

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:2] == ["docker", "inspect"]:
            container = cmd[-1]
            if container not in self.attached:
                return CommandResult(1, "", f"Error: No such object: {container}")
            return CommandResult(
                0, json.dumps({n: {} for n in self.attached[container]}), ""
            )
        if cmd[:3] == ["docker", "network", "inspect"]:
            network = cmd[-1]
            if network not in self.internal:
                return CommandResult(1, "", f"Error: network {network} not found")
            return CommandResult(0, json.dumps([{"Internal": self.internal[network]}]), "")
        return CommandResult(127, "", f"unexpected {cmd}")


def _config(tmp_path: Path, profiles: str = "rag,litellm") -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    return config


def _ctx(config: Path, run) -> doctor.Context:
    return doctor.Context(config, REPO, run=run, probes=doctor.Probes(),
                          now=datetime.now(timezone.utc))  # fmt: skip


@pytest.fixture
def containers(monkeypatch):
    """service -> (container, state) as the status report would give them."""
    found: dict[str, tuple[str | None, str | None]] = {}
    monkeypatch.setattr(doctor, "_core_container", lambda ctx, service: found.get(service))
    return found


def test_the_check_is_skipped_while_the_profile_is_off(tmp_path, containers):
    config = _config(tmp_path, profiles="litellm")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == doctor.SKIP


def test_an_extractor_on_internal_networks_only_passes(tmp_path, containers):
    config = _config(tmp_path)
    containers["qdrant-ingest-tika"] = ("papaia-qdrant-ingest-tika-1", "running")
    docker = Docker(
        {"papaia-qdrant-ingest-tika-1": ["papaia_papaia-rag-extract-net"]},
        {"papaia_papaia-rag-extract-net": True},
    )
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS, result.summary
    assert result.details["extractor_networks"] == {
        "qdrant-ingest-tika": ["papaia_papaia-rag-extract-net"]
    }


def test_an_extractor_with_a_routed_network_fails(tmp_path, containers):
    config = _config(tmp_path)
    containers["qdrant-ingest-tika"] = ("papaia-qdrant-ingest-tika-1", "running")
    docker = Docker(
        {"papaia-qdrant-ingest-tika-1": ["papaia-net", "papaia_papaia-rag-extract-net"]},
        {"papaia-net": False, "papaia_papaia-rag-extract-net": True},
    )
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.FAIL
    assert "qdrant-ingest-tika is on papaia-net, which is not internal" in result.summary


def test_networks_that_cannot_be_read_are_a_warning(tmp_path, containers):
    config = _config(tmp_path)
    containers["qdrant-ingest-tika"] = ("papaia-qdrant-ingest-tika-1", "running")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == doctor.WARN
    assert "could not be read" in result.summary


def test_a_stopped_extractor_is_not_inspected(tmp_path, containers):
    config = _config(tmp_path)
    containers["qdrant-ingest-tika"] = ("papaia-qdrant-ingest-tika-1", "exited")
    docker = Docker({}, {})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS
    assert docker.calls == []


def _keys(config: Path, search: str, ingest: str) -> None:
    from lib import common

    common.write_env_file(config / "ai" / "litellm" / ".env",
                          {"LITELLM_MASTER_KEY": "sk-synthetic-master"})
    common.write_env_file(config / "ai" / "rag" / ".env",
                          {"QDRANT_MCP_EMBEDDING_API_KEY": search, "QI_EMBEDDING_API_KEY": ingest})


def test_a_server_that_still_holds_the_master_key_is_a_warning(tmp_path, containers):
    config = _config(tmp_path)
    _keys(config, "sk-synthetic-master", "sk-synthetic-0001")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == doctor.WARN
    assert "QDRANT_MCP_EMBEDDING_API_KEY in ai/rag/.env still holds" in result.summary
    assert result.details["master_key_held_by"] == ["papaia-rag-search"]
    assert "sk-synthetic" not in json.dumps(result.details) + result.summary


def test_module_keys_pass(tmp_path, containers):
    config = _config(tmp_path)
    _keys(config, "sk-synthetic-0001", "sk-synthetic-0002")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == doctor.PASS, result.summary
    assert result.details["master_key_held_by"] == []


@pytest.mark.parametrize(
    ("models", "status"),
    [
        ([{"model_name": "papaia-chat"}], doctor.WARN),
        ([{"model_name": "papaia-embed"}], doctor.PASS),
    ],
)
def test_a_gateway_without_an_embedding_route_is_a_warning(tmp_path, containers, models, status):
    config = _config(tmp_path)
    rendered = config / "ai" / "litellm" / "config.yaml"
    rendered.parent.mkdir(parents=True)
    rendered.write_text(json.dumps({"model_list": models}), encoding="utf-8")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == status, result.summary
    assert ("no embedding route" in result.summary) is (status == doctor.WARN)


# ── the embedding models of the collections (#915) ────────────────────────


class Search(Docker):
    """Docker with the search server's `docker exec` answering `answer`."""

    def __init__(self, answer: object, exec_code: int = 0):
        # The search server sits on an internal network only, so the network check of the
        # profile passes and only the collections decide.
        super().__init__({"papaia-qdrant-mcp-1": ["papaia_papaia-rag-net"]},
                         {"papaia_papaia-rag-net": True})  # fmt: skip
        self.answer = answer
        self.exec_code = exec_code

    def __call__(self, cmd, timeout):
        if list(cmd)[:3] == ["docker", "exec", "papaia-qdrant-mcp-1"]:
            self.calls.append(list(cmd))
            return CommandResult(self.exec_code, json.dumps(self.answer) + "\n", "")
        return super().__call__(cmd, timeout)


def _routes(config: Path, *names: str) -> None:
    rendered = config / "ai" / "litellm" / "config.yaml"
    rendered.parent.mkdir(parents=True)
    models = [{"model_name": "papaia-embed"}] + [
        {"model_name": n, "model_info": {"mode": "embedding"}} for n in names
    ]
    rendered.write_text(json.dumps({"model_list": models}), encoding="utf-8")


def test_a_collection_on_a_model_without_a_route_fails(tmp_path, containers):
    config = _config(tmp_path)
    _routes(config)
    containers["qdrant-mcp"] = ("papaia-qdrant-mcp-1", "running")
    docker = Search({"collections": [["docs", "bge-m3"], ["wiki", "papaia-embed"]]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.FAIL
    assert ("the RAG collections embed with a model that is no embedding route of the "
            "gateway configuration: bge-m3 (collection docs)") in result.summary
    assert "docs/rag.md#embedding-models-at-the-upgrade" in result.summary
    assert result.details["unrouted_embedding_models"] == {"bge-m3": ["docs"]}
    [exec_call] = [c for c in docker.calls if c[:2] == ["docker", "exec"]]
    assert exec_call[3:6] == ["python", "-I", "-c"]


def test_collections_on_routes_pass(tmp_path, containers):
    config = _config(tmp_path)
    _routes(config, "bge-m3")
    containers["qdrant-mcp"] = ("papaia-qdrant-mcp-1", "running")
    docker = Search({"collections": [["docs", "bge-m3"], ["wiki", "papaia-embed"]]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS, result.summary
    assert "every collection embeds with an embedding route" in result.summary
    assert result.details["collection_models"] == {"docs": "bge-m3", "wiki": "papaia-embed"}


@pytest.mark.parametrize(
    ("state", "answer", "reason"),
    [
        ("exited", {}, "qdrant-mcp is exited"),
        ("running", {"error": "http", "code": 401}, "Qdrant answered with HTTP 401"),
        ("running", {"error": "unreachable"}, "Qdrant did not answer the search server"),
    ],
)
def test_models_that_cannot_be_read_are_a_warning(tmp_path, containers, state, answer, reason):
    config = _config(tmp_path)
    _routes(config)
    containers["qdrant-mcp"] = ("papaia-qdrant-mcp-1", state)
    result = doctor.check_rag(_ctx(config, Search(answer)))
    assert result.status == doctor.WARN
    assert f"could not be read ({reason})" in result.summary


def test_a_search_server_this_host_does_not_run_is_not_asked(tmp_path, containers):
    config = _config(tmp_path)
    _routes(config)
    docker = Search({"collections": [["docs", "bge-m3"]]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS, result.summary
    assert [c for c in docker.calls if c[:2] == ["docker", "exec"]] == []


def test_without_the_gateway_the_collections_are_not_asked(tmp_path, containers):
    config = _config(tmp_path, profiles="rag")
    containers["qdrant-mcp"] = ("papaia-qdrant-mcp-1", "running")
    docker = Search({"collections": [["docs", "bge-m3"]]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS, result.summary
    assert [c for c in docker.calls if c[:2] == ["docker", "exec"]] == []


# ── rag_encryption ─────────────────────────────────────────────────────────


class Host:
    """Answers docker info, findmnt, zfs and lsblk from a table of command prefixes."""

    def __init__(self, answers: dict[tuple[str, ...], CommandResult]):
        self.answers = answers

    def __call__(self, cmd, timeout):
        cmd = tuple(cmd)
        for prefix, result in self.answers.items():
            if cmd[: len(prefix)] == prefix:
                return result
        return CommandResult(127, "", f"unexpected {cmd}")


def _ok(out: str) -> CommandResult:
    return CommandResult(0, out, "")


ROOT = ("docker", "info")
FINDMNT = ("findmnt",)


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "linux")


def test_a_data_root_on_luks_passes(tmp_path, linux):
    host = Host({ROOT: _ok("/var/lib/docker\n"),
                 FINDMNT: _ok("/dev/mapper/vg-docker ext4\n"),
                 ("lsblk",): _ok("lvm\ncrypt\npart\ndisk\n")})
    result = doctor.check_rag_encryption(_ctx(_config(tmp_path), host))
    assert result.status == doctor.PASS, result.summary
    assert result.details["device_types"] == ["lvm", "crypt", "part", "disk"]


def test_a_plain_partition_is_a_warning(tmp_path, linux):
    host = Host({ROOT: _ok("/var/lib/docker\n"),
                 FINDMNT: _ok("/dev/sda2 ext4\n"),
                 ("lsblk",): _ok("part\ndisk\n")})
    result = doctor.check_rag_encryption(_ctx(_config(tmp_path), host))
    assert result.status == doctor.WARN
    assert "not encrypted at rest" in result.summary


@pytest.mark.parametrize(("value", "status"), [("aes-256-gcm", doctor.PASS),
                                               ("off", doctor.WARN)])
def test_a_zfs_dataset_counts_by_its_encryption(tmp_path, linux, value, status):
    host = Host({ROOT: _ok("/var/lib/docker\n"),
                 FINDMNT: _ok("rpool/docker zfs\n"),
                 ("zfs", "get"): _ok(value + "\n")})
    assert doctor.check_rag_encryption(_ctx(_config(tmp_path), host)).status == status


def test_a_subvolume_suffix_is_cut_from_the_device(tmp_path, linux):
    host = Host({ROOT: _ok("/var/lib/docker\n"),
                 FINDMNT: _ok("/dev/nvme0n1p3[/@docker] btrfs\n"),
                 ("lsblk", "-n", "-s", "-o", "TYPE", "/dev/nvme0n1p3"): _ok("part\ndisk\n")})
    result = doctor.check_rag_encryption(_ctx(_config(tmp_path), host))
    assert result.status == doctor.WARN
    assert result.details["device"] == "/dev/nvme0n1p3"


def test_what_cannot_be_read_is_skipped_not_warned(tmp_path, linux):
    result = doctor.check_rag_encryption(_ctx(_config(tmp_path), Host({})))
    assert result.status == doctor.SKIP
    assert "not determined" in result.summary


def test_the_encryption_check_is_skipped_off_linux_and_without_the_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "darwin")
    assert doctor.check_rag_encryption(_ctx(_config(tmp_path), Host({}))).status == doctor.SKIP
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    other = tmp_path / "other"
    other.mkdir()
    off = _config(other, profiles="litellm")
    assert doctor.check_rag_encryption(_ctx(off, Host({}))).summary == "the rag profile is off"


# ── the file papaia-manager writes for the knowledge map (platform/rag-collections.json) ──


def _collections_file(config: Path, generated_at: str) -> None:
    path = config / "platform" / "rag-collections.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "format": "papaia.rag-collections/1",
        "generated_at": generated_at,
        "collections": [{"collection": "contracts", "data_class": "confidential",
                         "read_roles": ["legal"], "last_success_at": None}],
    }), encoding="utf-8")


def _map_check(config: Path) -> doctor.CheckResult:
    return doctor.check_rag(_ctx(config, Docker({}, {})))


def test_a_missing_collections_file_is_named_without_a_warning(tmp_path, containers):
    result = _map_check(_config(tmp_path, profiles="rag,litellm,knowledge-map"))
    assert result.status == doctor.PASS, result.summary
    assert "no platform/rag-collections.json" in result.summary
    assert result.details["rag_collections_file"] == {"state": "missing", "collections": 0}


def test_a_current_collections_file_is_counted(tmp_path, containers):
    config = _config(tmp_path, profiles="rag,litellm,knowledge-map")
    _collections_file(config, datetime.now(timezone.utc).isoformat())
    result = _map_check(config)
    assert result.status == doctor.PASS, result.summary
    assert "rag-collections" not in result.summary
    assert result.details["rag_collections_file"] == {"state": "ok", "collections": 1}


@pytest.mark.parametrize(
    "generated_at", ["2020-01-01T00:00:00Z", "not a time"], ids=["stale", "malformed"]
)
def test_a_stale_or_malformed_collections_file_warns(tmp_path, containers, generated_at):
    config = _config(tmp_path, profiles="rag,litellm,knowledge-map")
    _collections_file(config, generated_at)
    result = _map_check(config)
    assert result.status == doctor.WARN
    assert "platform/rag-collections.json" in result.summary
    assert "administrators only" in result.summary


def test_the_collections_file_is_of_no_interest_without_the_map(tmp_path, containers):
    config = _config(tmp_path)
    _collections_file(config, "not a time")
    result = _map_check(config)
    assert result.status == doctor.PASS, result.summary
    assert "rag_collections_file" not in result.details


WORK_NET = "papaia-papaia-rag-work"


def _workplace(containers, attached: dict[str, list[str]]) -> Docker:
    """The workplace and the two bridges as running containers with these networks."""
    for service in ("papaia-work-bff", "qdrant-mcp-tls", "qdrant-ingest-tls"):
        containers[service] = (f"papaia-{service}-1", "running")
    return Docker(
        {f"papaia-{s}-1": attached.get(s, [WORK_NET]) for s in containers},
        {WORK_NET: True, "papaia-net": False, "papaia_papaia-rag-net": True},
    )


def test_the_opening_to_the_workplace_is_named(tmp_path, containers):
    config = _config(tmp_path, profiles="rag,litellm,work")
    docker = _workplace(containers, {"papaia-work-bff": ["papaia-net", WORK_NET]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.PASS, result.summary
    assert f"open to the workplace over {WORK_NET}" in result.summary
    assert "qdrant-mcp-tls and qdrant-ingest-tls" in result.summary
    assert result.details["rag_workplace_network"] == {
        "network": WORK_NET, "from": "papaia-work-bff",
        "to": ["qdrant-mcp-tls", "qdrant-ingest-tls"],
    }


@pytest.mark.parametrize("absent", ["papaia-work-bff", "qdrant-mcp-tls"])
def test_a_workplace_or_bridge_outside_the_network_is_a_warning(tmp_path, containers, absent):
    config = _config(tmp_path, profiles="rag,litellm,work")
    docker = _workplace(containers, {absent: ["papaia_papaia-rag-net"]})
    result = doctor.check_rag(_ctx(config, docker))
    assert result.status == doctor.WARN
    assert f"not on {WORK_NET}: {absent};" in result.summary


def test_without_the_workplace_nothing_is_said_about_an_opening(tmp_path, containers):
    config = _config(tmp_path, profiles="rag,litellm")
    result = doctor.check_rag(_ctx(config, Docker({}, {})))
    assert result.status == doctor.PASS, result.summary
    assert "workplace" not in result.summary
    assert "rag_workplace_network" not in result.details

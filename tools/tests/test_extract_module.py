"""The text extraction of the workplace in the stack (ADR 0050, docs/extraction.md): one
Tika server for the profiles `work` and `rag`, papaia-extract in front of it for the
workplace, an internal network of their own, and `doctor extract`. The service itself is
tested in test_extract_service.py."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import compat, doctor, status
from tests.test_extract_service import ex

REPO = Path(__file__).resolve().parents[2]
EXTRACT_COMPOSE = REPO / "src" / "infra" / "extract" / "docker-compose.yml"
WORK_COMPOSE = REPO / "src" / "infra" / "work" / "docker-compose.yml"
RAG_DIR = REPO / "src" / "ai" / "rag"
NETWORK = "papaia-extract-net"


def _services(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["services"]


def _every_service() -> dict[str, dict]:
    found: dict[str, dict] = {}
    for path in compat.compose_files(REPO / "src" / "docker-compose.yml"):
        # The root file only includes the fragments.
        found.update(yaml.safe_load(path.read_text(encoding="utf-8")).get("services") or {})
    return found


def _tika() -> dict:
    return _services(RAG_DIR / "docker-compose.yml")["qdrant-ingest-tika"]


def _config() -> dict:
    return json.loads((RAG_DIR / "tika-config.json").read_text(encoding="utf-8"))


# ── the wiring ───────────────────────────────────────────────────────────────


def test_the_extraction_runs_with_the_workplace_and_its_parser_once_for_both_profiles():
    services = compat.resolve_core_services(REPO)
    assert services["papaia-extract"] == ["work"]
    assert services["qdrant-ingest-tika"] == ["rag", "work"]
    tika = [n for n, s in _every_service().items() if "apache/tika" in str(s.get("image"))]
    assert tika == ["qdrant-ingest-tika"]


def test_the_network_has_no_route_out_and_holds_the_workplace_and_the_extraction():
    declared = yaml.safe_load(EXTRACT_COMPOSE.read_text(encoding="utf-8"))["networks"]
    assert declared[NETWORK] == {"driver": "bridge", "internal": True}
    members = {n for n, s in _every_service().items() if NETWORK in (s.get("networks") or [])}
    assert members == {"papaia-work-bff", "papaia-extract", "qdrant-ingest-tika"}


@pytest.mark.parametrize("name", ["papaia-extract", "qdrant-ingest-tika"])
def test_neither_publishes_a_port_and_both_are_locked_down(name):
    service = _every_service()[name]
    assert "ports" not in service
    assert service["networks"] == [NETWORK]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["mem_limit"] and service["pids_limit"]
    assert service["healthcheck"]["test"]
    assert service["labels"]["de.fidonis.module"] == "papaia-extract"


def test_the_workplace_is_told_the_address_and_starts_without_it():
    bff = _services(WORK_COMPOSE)["papaia-work-bff"]
    gate = _services(EXTRACT_COMPOSE)["papaia-extract"]
    assert bff["environment"]["WORK_EXTRACT_URL"] == "http://papaia-extract:8000"
    assert "--listen=0.0.0.0:8000" in gate["command"]
    assert "--engine=http://qdrant-ingest-tika:9998" in gate["command"]
    # Without extraction the workplace runs and takes text files only.
    assert "papaia-extract" not in bff["depends_on"]


def test_no_add_on_may_attach_the_service():
    assert "papaia-extract" in compat.NEVER_ATTACHABLE


# ── the parser's configuration ───────────────────────────────────────────────


def test_the_configuration_is_mounted_into_the_server():
    tika = _tika()
    (mount,) = tika["volumes"]
    assert (RAG_DIR / mount["source"]).is_file()
    assert mount["read_only"] is True and mount["bind"]["create_host_path"] is False
    assert tika["command"] == ["-c", mount["target"]]
    assert tika["image"].split("@")[0].endswith("-full"), "OCR needs the full image"


def test_ocr_runs_only_for_the_workplace():
    """The ingester and the search server use the server's default parser, which must read a
    file as it did before the OCR engine came with the image."""
    config = _config()
    assert config["text-recognizers"] == [{"tesseract-ocr-parser": {"skipOcr": True}}]
    assert config["parse-context"] == {"text-recognizers": {"enabled": False}}
    workplace = config["presets"][ex.EXTRACT]
    assert workplace["text-recognizers"] == {"enabled": True}
    assert workplace["tesseract-ocr-parser"]["skipOcr"] is False
    assert workplace["tesseract-ocr-parser"]["language"] == "deu+eng"
    probe = config["presets"][ex.PROBE]
    assert "text-recognizers" not in probe and probe["embedded-limits"] == {"maxDepth": 0}


def test_the_configuration_fits_the_limits_of_the_service():
    config = _config()
    # Four parser processes, the server's own default, which the RAG system had before the
    # service arrived: it takes at most half of them, so the other half stays for the RAG system.
    assert config["pipes"]["numClients"] == 4 == 2 * ex.WORKERS
    for preset in (ex.PROBE, ex.EXTRACT):
        settings = config["presets"][preset]
        # The service takes at most 1000 pages (Limits.from_env).
        assert settings["pdf-parser"]["maxPages"] == 1000
        # The parser gives up before the service stops waiting for it.
        limit = settings["timeout-limits"]["totalTaskTimeoutMillis"]
        assert limit < ex.TIMEOUT_SECONDS * 1000


def test_the_operator_settings_are_documented():
    root = (REPO / "src" / ".env.example").read_text(encoding="utf-8")
    gate = _services(EXTRACT_COMPOSE)["papaia-extract"]
    for name in gate["environment"]:
        if name.startswith("EXTRACT_"):
            assert f"# {name}=" in root, name


# ── doctor ───────────────────────────────────────────────────────────────────


class Docker:
    """`docker inspect` and `docker network inspect` for the two containers."""

    def __init__(self, networks: dict[str, dict[str, bool]]):
        self.networks = networks

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        if cmd[:2] == ["docker", "inspect"]:
            attached = self.networks[cmd[-1]]
            return status.CommandResult(0, json.dumps({name: {} for name in attached}), "")
        internal = {n: i for found in self.networks.values() for n, i in found.items()}
        return status.CommandResult(0, json.dumps([{"Internal": internal[cmd[-1]]}]), "")


def _check(tmp_path, healths: dict[str, status.Health], *, profiles: str = "work",
           routed: str = "", reachable: bool = True):
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    containers = [
        status.Container(name="" if health == status.Health.MISSING else f"papaia-{service}-1",
                         service=service, role="r", state="running", status_text="",
                         health=health)
        for service, health in healths.items()
    ]
    run = Docker({
        f"papaia-{service}-1": {"papaia_papaia-extract-net": True,
                                **({"papaia-net": False} if service == routed else {})}
        for service in healths
    })
    ctx = doctor.Context(config, REPO, run=run, probes=doctor.Probes(),
                         now=datetime.now(timezone.utc))
    ctx._status = status.StatusReport(
        generated_at="", platform_version="", compose_project="papaia",
        docker=status.DockerState(reachable=reachable),
        core=[status.Module("papaia-extract", "core", "papaia", containers)],
    )
    return doctor.check_extract(ctx)


HEALTHY = {"papaia-extract": status.Health.HEALTHY,
           "qdrant-ingest-tika": status.Health.HEALTHY}


def test_doctor_passes_while_both_services_are_healthy(tmp_path):
    result = _check(tmp_path, HEALTHY)

    assert result.status == doctor.PASS, result.summary
    assert result.details["services"] == {"papaia-extract": "healthy",
                                          "qdrant-ingest-tika": "healthy"}


@pytest.mark.parametrize("service", list(HEALTHY))
@pytest.mark.parametrize(
    "health", [status.Health.MISSING, status.Health.STOPPED, status.Health.UNHEALTHY])
def test_doctor_reports_a_missing_or_failing_service(tmp_path, service, health):
    result = _check(tmp_path, {**HEALTHY, service: health})

    assert result.status == doctor.FAIL
    assert service in result.summary


def test_doctor_reports_a_service_the_stack_does_not_know(tmp_path):
    result = _check(tmp_path, {"qdrant-ingest-tika": status.Health.HEALTHY})

    assert result.status == doctor.FAIL and "papaia-extract has no container" in result.summary


def test_doctor_warns_while_a_service_starts(tmp_path):
    result = _check(tmp_path, {**HEALTHY, "papaia-extract": status.Health.STARTING})

    assert result.status == doctor.WARN


def test_doctor_fails_for_a_route_out_of_the_host(tmp_path):
    result = _check(tmp_path, HEALTHY, routed="qdrant-ingest-tika")

    assert result.status == doctor.FAIL and "papaia-net" in result.summary


@pytest.mark.parametrize(
    ("profiles", "reachable"), [("rag", True), ("work", False)])
def test_doctor_skips_without_the_workplace_or_docker(tmp_path, profiles, reachable):
    result = _check(tmp_path, HEALTHY, profiles=profiles, reachable=reachable)

    assert result.status == doctor.SKIP

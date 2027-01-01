"""`papaia-ctl doctor`: preflight and diagnostics.

Nothing outside the process is touched. Docker is `FakeDocker`; the disk, the
network, the name resolver and the certificates are stubbed through `Probes`.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from jsonschema import Draft202012Validator
from stack_helpers import (
    NOW,
    RUNTIMES_WITH_NVIDIA,
    SYSTEM_DF,
    FakeDocker,
    healthy_addon,
    healthy_core,
    lifecycle_container,
    localai_container,
    not_found,
    ps_line,
    smtp_relay_container,
)

from lib import cli, doctor, smtp, status
from lib.doctor import FAIL, PASS, SKIP, WARN, CertReadError, MemInfo, Probes
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((REPO / "tools" / "schemas" / "doctor.schema.json").read_text("utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)

GIB = 1024**3


# ─────────────────────────────────────────────────────────────────────────
# helpers
# ─────────────────────────────────────────────────────────────────────────


def probes(**overrides) -> Probes:
    values = {
        "disk_usage": lambda path: (500 * GIB, 400 * GIB),
        "connect": lambda host, port: False,
        "resolve": lambda host: doctor.RESOLVED,
        "cert_enddate": lambda path, run: NOW + timedelta(days=365),
        "meminfo": lambda: MemInfo(16 * GIB, 12 * GIB, 0, 0),
        "loadavg": lambda: (0.3, 0.2, 0.1),
        "cpu_count": lambda: 8,
        "in_container": lambda: False,
        "kernel_clock_synchronized": lambda: True,
        "smtp_probe": lambda *args: smtp.ProbeResult(True, "ok", login="ok"),
        "dev_root": Path("/papaia-test-has-no-devices"),
        # Not a Mac unless a test says so, wherever the suite runs.
        "launchd_host": lambda: False,
        # No request leaves the test: every platform host answers without a cookie.
        "http_get": lambda address, url, ca_file: (200, [], None),
        "litellm_admins": lambda config_dir, repo_root: None,
    }
    values.update(overrides)
    return Probes(**values)


def healthy_docker(**kwargs) -> FakeDocker:
    return FakeDocker(healthy_core() + healthy_addon(), **kwargs)


def run_doctor(stack, docker=None, *, skip=None, **probe_overrides) -> doctor.DoctorReport:
    return doctor.run_checks(
        stack["config"],
        stack["repo"],
        skip=skip,
        run=docker or healthy_docker(),
        probes=probes(**probe_overrides),
        now=NOW,
    )


def result(report: doctor.DoctorReport, name: str) -> doctor.CheckResult:
    return next(c for c in report.checks if c.name == name)


def add_certs(stack, *names: str) -> None:
    certs = stack["config"] / "certs"
    certs.mkdir(exist_ok=True)
    for name in names:
        (certs / name).write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")


def set_env(stack, **values: str) -> None:
    env = stack["config"] / ".env"
    with env.open("a", encoding="utf-8", newline="\n") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


PROFILES = "keycloak,oauth2-proxy,librechat-websearch"

# One GPU as `nvidia-smi --query-gpu=... --format=csv,noheader,nounits` prints it.
NVIDIA_ONE = "0, NVIDIA GeForce RTX 4090, 560.35.03, 24564, 3012, 12, 54\n"

# `rocm-smi --showmeminfo vram --showuse --showtemp --json`, trimmed to the
# fields that matter; the temperature keys are listed junction-first on purpose.
ROCM_ONE = json.dumps(
    {
        "card0": {
            "VRAM Total Memory (B)": "17163091968",
            "VRAM Total Used Memory (B)": "1073741824",
            "GPU use (%)": "7",
            "Temperature (Sensor junction) (C)": "43.0",
            "Temperature (Sensor edge) (C)": "41.0",
        },
        "system": {"Driver version": "6.2.4"},
    }
)


def enable_localai(stack, variant: str | None = None) -> None:
    values = {"COMPOSE_PROFILES": f"{PROFILES},localai"}
    if variant is not None:
        values["LOCALAI_IMAGE_VARIANT"] = variant
    set_env(stack, **values)


def enable_voice(stack, variant: str | None = None) -> None:
    values = {"COMPOSE_PROFILES": f"{PROFILES},voice"}
    if variant is not None:
        values["VOICE_TTS_IMAGE_VARIANT"] = variant
    set_env(stack, **values)


def fake_dev(tmp_path: Path, *, kfd: bool = False, render_node: bool = False) -> Path:
    """A stand-in for /dev with the device nodes a GPU host would have."""
    dev = tmp_path / "dev"
    (dev / "dri").mkdir(parents=True, exist_ok=True)
    if kfd:
        (dev / "kfd").write_text("", encoding="utf-8")
    if render_node:
        (dev / "dri" / "renderD128").write_text("", encoding="utf-8")
    return dev


def nvidia_docker(
    smi: CommandResult | str = NVIDIA_ONE, *, runtimes: str = RUNTIMES_WITH_NVIDIA, **kwargs
) -> FakeDocker:
    """A host whose `nvidia-smi` answers and whose Docker has the nvidia runtime."""
    answer = CommandResult(0, smi, "") if isinstance(smi, str) else smi
    return healthy_docker(
        tools={"nvidia-smi": answer, "rocm-smi": CommandResult(0, ROCM_ONE, "")},
        runtimes=CommandResult(0, runtimes + "\n", ""),
        **kwargs,
    )


def container_docker(
    smi: CommandResult | str = NVIDIA_ONE,
    *,
    runtimes: str = RUNTIMES_WITH_NVIDIA,
    localai: str | None = "running",
    **kwargs,
) -> FakeDocker:
    """The same GPU host as `nvidia_docker`, for a `doctor` that runs in a
    container: `nvidia-smi` answers only when it is exec'd into LocalAI's, which
    is `localai` (a container state, or None for one that was never created)."""
    answer = CommandResult(0, smi, "") if isinstance(smi, str) else smi
    containers = localai_container(localai) if localai else []
    return FakeDocker(
        healthy_core() + containers + healthy_addon(),
        tools={"nvidia-smi": answer},
        runtimes=CommandResult(0, runtimes + "\n", ""),
        **kwargs,
    )


def gpu_in_a_container(stack, docker: FakeDocker, variant: str = "nvidia-cuda-13"):
    enable_localai(stack, variant)
    return result(run_doctor(stack, docker=docker, in_container=lambda: True), "gpu")


# ─────────────────────────────────────────────────────────────────────────
# the report as a whole
# ─────────────────────────────────────────────────────────────────────────


def test_healthy_installation_passes_and_validates(stack):
    add_certs(stack, "local-ca.crt")
    overlay = stack["config"] / "overlay" / "platform"
    overlay.mkdir(parents=True)
    (overlay / "branding.yaml").write_text("contact: {name: IT-Service}\n", encoding="utf-8")
    report = run_doctor(stack)

    assert [c.status for c in report.checks] == [
        PASS,  # docker_version
        PASS,  # disk_space
        PASS,  # docker_usage
        PASS,  # memory
        PASS,  # cpu
        SKIP,  # profile_size: an installation without a size profile
        SKIP,  # gpu: LocalAI is not enabled
        SKIP,  # localai_native: LocalAI runs in its container
        PASS,  # ports
        PASS,  # direct_ports: only the edge publishes ports
        PASS,  # addon_ports: no protected service publishes one
        SKIP,  # dns: only local hostnames configured
        PASS,  # time_sync
        PASS,  # certs
        SKIP,  # smtp: the mail relay is not enabled
        SKIP,  # mail_answer_file: no question round record
        SKIP,  # alerting: no ALERT_MAIL_TO
        PASS,  # addon_compat
        PASS,  # addon_files: no add-on with a name of the suite on other files
        PASS,  # addon_data: the fixture add-on mounts no folder
        PASS,  # container_health
        SKIP,  # model_gateway: the fixture has no litellm profile
        SKIP,  # model_ready: idem
        SKIP,  # model_gateway_content: idem
        SKIP,  # model_gateway_classes: idem
        SKIP,  # model_endpoints: no inference host declared
        SKIP,  # model_usage: the agentgateway profile is off
        SKIP,  # agentgateway_ui: the same
        PASS,  # modules: the add-on attaches nothing, no catalog to probe
        SKIP,  # revocations_age: no platform catalog
        PASS,  # image_signatures: nothing runs in the fake
        SKIP,  # lifecycle: the lifecycle profile is off
        SKIP,  # startgate: the lifecycle profile is off
        SKIP,  # state_epoch: no backup target in the fixture
        SKIP,  # siem: the audit profile is off
        SKIP,  # audit_outbox: no outbox on this host
        PASS,  # approvals: four eyes off by default
        SKIP,  # halt: no halt folder before the first start
        PASS,  # contact_point
        SKIP,  # network: no SQL source, no direct route
        WARN,  # egress: the fixture's profiles predate the always-on egress profile
        SKIP,  # source_protection: no SQL Server source
        SKIP,  # identity: no federation
        SKIP,  # realm: no realm sync account in the fixture
        SKIP,  # pairings: the fixture checkout has no bill of materials
        SKIP,  # paperless_gate: no add-on serves mcp-paperless
        SKIP,  # people_members: no module lists persons of the realm
        SKIP,  # rollback_window: no rollback key on this host
        SKIP,  # upgrade_changes: no change manifests in the fixture checkout
        PASS,  # overlay_drift: no overlay file and no override of the operator
        PASS,  # person_export: no archive of an information request
        SKIP,  # erasure_journal: the lifecycle profile is off
        SKIP,  # edge_app_origin: the bundled proxy is not enabled
        SKIP,  # idp_console: no windows (the bundled proxy is not enabled)
        SKIP,  # ctl_runtime: the fixture checkout has no tools/runtime.lock
        SKIP,  # rendered_files: nothing rendered in the fixture
        PASS,  # env_files: the fixture checkout ships no .env.example
        SKIP,  # rag: the rag profile is off
        SKIP,  # rag_encryption: the rag profile is off
        SKIP,  # extract: the work profile is off
    ]
    assert report.ok
    assert report.exit_code == 0
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))


def test_registry_names_are_unique_and_in_the_documented_order():
    assert doctor.CHECK_NAMES == (
        "docker_version",
        "disk_space",
        "docker_usage",
        "memory",
        "cpu",
        "profile_size",
        "gpu",
        "localai_native",
        "ports",
        "direct_ports",
        "addon_ports",
        "dns",
        "time_sync",
        "certs",
        "smtp",
        "mail_answer_file",
        "alerting",
        "addon_compat",
        "addon_files",
        "addon_data",
        "container_health",
        "model_gateway",
        "model_ready",
        "model_gateway_content",
        "model_gateway_classes",
        "model_endpoints",
        "model_usage",
        "agentgateway_ui",
        "modules",
        "revocations_age",
        "image_signatures",
        "lifecycle",
        "startgate",
        "state_epoch",
        "siem",
        "audit_outbox",
        "approvals",
        "halt",
        "contact_point",
        "network",
        "egress",
        "source_protection",
        "identity",
        "realm",
        "pairings",
        "paperless_gate",
        "people_members",
        "rollback_window",
        "upgrade_changes",
        "overlay_drift",
        "person_export",
        "erasure_journal",
        "edge_app_origin",
        "idp_console",
        "ctl_runtime",
        "rendered_files",
        "env_files",
        "rag",
        "rag_encryption",
        "extract",
    )


def test_any_fail_means_exit_2_warnings_and_skips_do_not(stack):
    failing = run_doctor(stack, docker=healthy_docker(engine=CommandResult(1, "", "no daemon")))
    assert failing.exit_code == 2
    assert not failing.ok

    warning_only = run_doctor(stack, disk_usage=lambda path: (500 * GIB, 5 * GIB))  # warn, not fail
    assert result(warning_only, "disk_space").status == WARN
    assert warning_only.exit_code == 0


def test_summary_counts_every_status(stack):
    report = run_doctor(stack, docker=healthy_docker(engine=CommandResult(1, "", "x")))

    counts = report.summary
    assert sum(counts.values()) == len(doctor.CHECKS)
    assert counts[FAIL] >= 1


def test_a_crashing_check_is_reported_not_raised(stack):
    def explode(path):
        raise RuntimeError("boom")

    report = run_doctor(stack, disk_usage=explode)

    crashed = result(report, "disk_space")
    assert crashed.status == FAIL
    assert crashed.summary == "check crashed: RuntimeError: boom"
    # the other checks still ran
    assert result(report, "docker_version").status == PASS
    assert report.exit_code == 2


# ─────────────────────────────────────────────────────────────────────────
# --skip
# ─────────────────────────────────────────────────────────────────────────


def test_skip_marks_checks_without_running_them(stack):
    docker = healthy_docker()
    report = run_doctor(stack, docker=docker, skip=["docker_version", "container_health"])

    assert result(report, "docker_version").status == SKIP
    assert result(report, "docker_version").summary == "skipped (--skip)"
    assert result(report, "container_health").status == SKIP
    assert not any(c[:2] == ["docker", "version"] for c in docker.calls)


def test_skip_rejects_unknown_names_and_lists_the_valid_ones(stack):
    with pytest.raises(doctor.DoctorError, match="nope.*Valid: docker_version"):
        run_doctor(stack, skip=["dns", "nope"])


def test_skip_accepts_comma_free_names_with_whitespace():
    assert doctor.parse_skip([" dns ", "certs"]) == ["dns", "certs"]
    assert doctor.parse_skip(None) == []


# ─────────────────────────────────────────────────────────────────────────
# docker_version
# ─────────────────────────────────────────────────────────────────────────


def test_docker_version_reports_engine_and_compose(stack):
    check = result(run_doctor(stack), "docker_version")

    assert check.status == PASS
    assert check.summary == "Docker Engine 27.0.3, Compose 2.29.1"
    assert check.details == {"engine": "27.0.3", "compose": "2.29.1", "min_compose": "2.20.0"}


def test_compose_older_than_the_minimum_fails(stack):
    docker = healthy_docker(compose=CommandResult(0, "2.19.1\n", ""))
    check = result(run_doctor(stack, docker=docker), "docker_version")

    assert check.status == FAIL
    assert "2.19.1" in check.summary and "2.20.0" in check.summary


@pytest.mark.parametrize("output", ["v2.29.1\n", "v2.29.1-desktop.1\n", "2.20.0\n"])
def test_compose_version_spellings_are_accepted(stack, output):
    docker = healthy_docker(compose=CommandResult(0, output, ""))

    assert result(run_doctor(stack, docker=docker), "docker_version").status == PASS


def test_unreadable_compose_version_is_a_warning(stack):
    docker = healthy_docker(compose=CommandResult(0, "dev\n", ""))

    assert result(run_doctor(stack, docker=docker), "docker_version").status == WARN


def test_missing_compose_plugin_fails(stack):
    docker = healthy_docker(compose=CommandResult(1, "", "unknown command"))
    check = result(run_doctor(stack, docker=docker), "docker_version")

    assert check.status == FAIL
    assert "Compose" in check.summary


def test_unreachable_daemon_and_missing_binary_fail_differently(stack):
    daemon = healthy_docker(engine=CommandResult(1, "", "Cannot connect to the Docker daemon"))
    missing = healthy_docker(engine=CommandResult(127, "", "docker: command not found"))

    assert "not reachable" in result(run_doctor(stack, docker=daemon), "docker_version").summary
    assert "not found" in result(run_doctor(stack, docker=missing), "docker_version").summary


# ─────────────────────────────────────────────────────────────────────────
# disk_space
# ─────────────────────────────────────────────────────────────────────────


def test_disk_space_measures_config_dir_and_backup_dir_in_bytes(stack, tmp_path):
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    set_env(stack, PAPAIA_BACKUP_DIR=str(backup_dir))
    seen: list[Path] = []

    def usage(path):
        seen.append(path)
        return (500 * GIB, 123 * GIB)

    check = result(run_doctor(stack, disk_usage=usage), "disk_space")

    assert check.status == PASS
    assert {Path(p["path"]) for p in check.details["paths"]} == {stack["config"], backup_dir}
    assert all(p["free_bytes"] == 123 * GIB for p in check.details["paths"])
    assert all(p["total_bytes"] == 500 * GIB for p in check.details["paths"])


@pytest.mark.parametrize(
    ("free_gib", "expected"),
    [(400, PASS), (10, PASS), (9, WARN), (2, WARN), (1, FAIL), (0, FAIL)],
)
def test_disk_space_thresholds(stack, free_gib, expected):
    check = result(
        run_doctor(stack, disk_usage=lambda p: (500 * GIB, free_gib * GIB)), "disk_space"
    )

    assert check.status == expected


def test_disk_space_reports_the_worst_path(stack, tmp_path):
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    set_env(stack, PAPAIA_BACKUP_DIR=str(backup_dir))

    def usage(path):
        return (500 * GIB, 1 * GIB if path == backup_dir else 300 * GIB)

    check = result(run_doctor(stack, disk_usage=usage), "disk_space")

    assert check.status == FAIL
    assert "backup_dir" in check.summary


def test_disk_space_uses_the_nearest_existing_parent_before_setup(tmp_path, stack):
    missing = tmp_path / "not" / "yet" / "there"
    measured: list[Path] = []

    def usage(path):
        measured.append(path)
        return (500 * GIB, 400 * GIB)

    doctor.run_checks(
        missing, stack["repo"], run=healthy_docker(), probes=probes(disk_usage=usage), now=NOW
    )

    assert tmp_path in measured


def test_docker_data_root_is_measured_when_the_host_can_see_it(stack, tmp_path):
    root = tmp_path / "docker-root"
    root.mkdir()
    docker = healthy_docker(root_dir=str(root))
    check = result(run_doctor(stack, docker=docker), "disk_space")

    assert "docker_root" in {p["label"] for p in check.details["paths"]}


def test_docker_data_root_inside_a_vm_is_skipped_with_a_note(stack):
    docker = healthy_docker(root_dir="/var/lib/docker-in-a-vm-that-is-not-here")
    check = result(run_doctor(stack, docker=docker), "disk_space")

    assert "docker_root" not in {p["label"] for p in check.details["paths"]}
    assert any("docker_root" in note for note in check.details["notes"])


# ─────────────────────────────────────────────────────────────────────────
# docker_usage
# ─────────────────────────────────────────────────────────────────────────


def df_docker(output: str | CommandResult = SYSTEM_DF, **kwargs) -> FakeDocker:
    answer = CommandResult(0, output, "") if isinstance(output, str) else output
    return healthy_docker(df=answer, **kwargs)


def test_docker_usage_reports_every_row_with_its_size_and_what_is_reclaimable(stack):
    report = run_doctor(stack)
    check = result(report, "docker_usage")

    assert check.status == PASS
    assert check.summary == (
        "Docker uses 102.3GB: images 50.46GB (14.08GB reclaimable),"
        " containers 235.9MB (16.38kB reclaimable),"
        " volumes 26.08GB (23.46GB reclaimable),"
        " build cache 25.53GB (20.73GB reclaimable)"
    )
    assert check.details["types"] == {
        "images": {
            "count": 53,
            "active": 31,
            "size_bytes": 50_460_000_000,
            "reclaimable_bytes": 14_080_000_000,
        },
        "containers": {
            "count": 32,
            "active": 31,
            "size_bytes": 235_900_000,
            "reclaimable_bytes": 16_380,
        },
        "volumes": {
            "count": 75,
            "active": 22,
            "size_bytes": 26_080_000_000,
            "reclaimable_bytes": 23_460_000_000,
        },
        "build_cache": {
            "count": 897,
            "active": 0,
            "size_bytes": 25_530_000_000,
            "reclaimable_bytes": 20_730_000_000,
        },
    }
    assert check.details["total_bytes"] == 102_305_900_000
    assert check.details["reclaimable_bytes"] == 58_270_016_380
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))


def test_docker_usage_asks_the_daemon_one_read_only_question(stack):
    docker = healthy_docker()
    run_doctor(stack, docker=docker)

    asked = [c for c in docker.calls if c[:2] == ["docker", "system"]]
    assert asked == [["docker", "system", "df", "--format", "{{json .}}"]]


def test_docker_usage_never_warns_however_much_docker_has_taken(stack):
    huge = (
        '{"Active":"1","Reclaimable":"900.0TB (99%)","Size":"1000TB","TotalCount":"9",'
        '"Type":"Local Volumes"}\n'
    )
    report = run_doctor(stack, docker=df_docker(huge))

    assert result(report, "docker_usage").status == PASS
    assert report.exit_code == 0


def test_docker_usage_works_the_same_inside_a_container(stack):
    # It asks the daemon over the socket, not the file system, so a container
    # that cannot see the data root can still read it.
    docker = healthy_docker()
    inside = result(run_doctor(stack, docker=docker, in_container=lambda: True), "docker_usage")

    assert inside.status == PASS
    assert inside.details["total_bytes"] == 102_305_900_000


def test_docker_usage_can_be_left_out_and_then_costs_nothing(stack):
    docker = healthy_docker()
    check = result(run_doctor(stack, docker=docker, skip=["docker_usage"]), "docker_usage")

    assert check.status == SKIP
    assert not any(c[:2] == ["docker", "system"] for c in docker.calls)


def test_docker_usage_runs_before_setup_because_it_needs_no_configuration(tmp_path):
    check = result(
        doctor.run_checks(
            tmp_path / "nowhere",
            tmp_path / "repo",
            run=healthy_docker(),
            probes=probes(),
            now=NOW,
        ),
        "docker_usage",
    )

    assert check.status == PASS


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (not_found("docker"), "docker not found"),
        (CommandResult(124, "", "docker timed out after 20s"), "timed out after 20s"),
        (
            CommandResult(1, "", "Cannot connect to the Docker daemon at unix:///docker.sock"),
            "Cannot connect to the Docker daemon",
        ),
        (CommandResult(1, "", ""), "exit 1"),
        (CommandResult(0, "", ""), "cannot read the docker system df output"),
        (CommandResult(0, "TYPE  TOTAL  ACTIVE\nImages 53 31\n", ""), "cannot read"),
    ],
)
def test_docker_usage_that_cannot_be_read_is_skipped_with_the_reason_and_never_failed(
    stack, answer, reason
):
    report = run_doctor(stack, docker=df_docker(answer))
    check = result(report, "docker_usage")

    assert check.status == SKIP
    assert reason in check.summary
    assert check.details == {}
    assert report.exit_code == 0


def test_docker_usage_keeps_what_it_can_read_of_a_changed_output(stack):
    # A line that is not JSON, a row Docker may add later, a size that is not one,
    # and a build cache with no share after its reclaimable size.
    output = (
        "WARNING: something on the way\n"
        '{"Active":"2","Reclaimable":"1.5GB (30%)","Size":"5GB","TotalCount":"4","Type":"Images"}\n'
        '{"Active":"1","Reclaimable":"0B","Size":"1GB","TotalCount":"1","Type":"Plugins"}\n'
        '{"Active":"1","Reclaimable":"0B","Size":"lots","TotalCount":"1","Type":"Containers"}\n'
        '{"Active":"x","Reclaimable":"200MB","Size":"1.2GB","TotalCount":"","Type":"Build Cache"}\n'
        "[1, 2]\n"
    )
    check = result(run_doctor(stack, docker=df_docker(output)), "docker_usage")

    assert check.status == PASS
    assert list(check.details["types"]) == ["images", "build_cache"]
    # Counts that are not numbers are unknown, not zero; the sizes still count.
    assert check.details["types"]["build_cache"] == {
        "count": None,
        "active": None,
        "size_bytes": 1_200_000_000,
        "reclaimable_bytes": 200_000_000,
    }
    assert check.details["total_bytes"] == 6_200_000_000
    assert check.summary == (
        "Docker uses 6.2GB: images 5GB (1.5GB reclaimable), build cache 1.2GB"
        " (200MB reclaimable)"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("50.46GB", 50_460_000_000),
        ("235.9MB", 235_900_000),
        ("16.38kB", 16_380),
        ("16.38KB", 16_380),
        ("0B", 0),
        ("14.08GB (27%)", 14_080_000_000),
        ("1.5TB", 1_500_000_000_000),
        ("  7 MB", 7_000_000),
        ("lots", None),
        ("GB", None),
        ("", None),
        (None, None),
        (12, None),
    ],
)
def test_docker_sizes_are_decimal_with_the_share_after_them_ignored(text, expected):
    assert doctor.parse_docker_size(text) == expected


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (0, "0B"),
        (999, "999B"),
        (16_380, "16.38kB"),
        (235_900_000, "235.9MB"),
        (50_460_000_000, "50.46GB"),
        (102_305_900_000, "102.3GB"),
        (1_500_000_000_000, "1.5TB"),
    ],
)
def test_sizes_are_written_back_the_way_docker_spells_them(value, text):
    assert doctor._fmt_docker_size(value) == text


# ─────────────────────────────────────────────────────────────────────────
# memory
# ─────────────────────────────────────────────────────────────────────────


def meminfo(total_gib: float, available_gib: float, swap_gib: float = 0, swap_free_gib: float = 0):
    def read():
        return MemInfo(
            int(total_gib * GIB),
            int(available_gib * GIB),
            int(swap_gib * GIB),
            int(swap_free_gib * GIB),
        )

    return read


def test_memory_reports_total_available_and_swap_in_bytes(stack):
    check = result(run_doctor(stack, meminfo=meminfo(16, 12, 4, 3)), "memory")

    assert check.status == PASS
    assert check.details == {
        "source": "proc",
        "total_bytes": 16 * GIB,
        "available_bytes": 12 * GIB,
        "used_percent": 25.0,
        "swap_total_bytes": 4 * GIB,
        "swap_used_bytes": 1 * GIB,
    }
    assert check.summary == "16.0 GiB total, 12.0 GiB available (25 % used)"


@pytest.mark.parametrize(
    ("total_gib", "available_gib", "expected"),
    [
        (16, 12, PASS),
        (8, 5, PASS),  # the documented minimum, as a host reports it
        (7, 5, WARN),  # total below the recommended 8 GB
        (16, 0.9, WARN),  # less than 1 GiB available
        (64, 3, WARN),  # more than 1 GiB, but under 10 % of the total
        (16, 0.2, WARN),
    ],
)
def test_memory_thresholds(stack, total_gib, available_gib, expected):
    check = result(run_doctor(stack, meminfo=meminfo(total_gib, available_gib)), "memory")

    assert check.status == expected


def test_memory_pressure_is_a_warning_and_never_fails_the_run(stack):
    report = run_doctor(stack, meminfo=meminfo(1, 0.01))

    assert result(report, "memory").status == WARN
    assert report.exit_code == 0


def test_memory_falls_back_to_the_docker_daemon_without_proc(stack):
    check = result(run_doctor(stack, meminfo=lambda: None), "memory")

    assert check.status == PASS  # the default FakeDocker daemon reports 16 GiB
    assert check.details["source"] == "docker_info"
    assert check.details["total_bytes"] == 16 * GIB
    assert check.details["available_bytes"] is None
    assert "cannot be read" in check.summary


def test_memory_total_from_the_daemon_is_still_compared_with_the_recommendation(stack):
    docker = healthy_docker(totals=CommandResult(0, f"2 {4 * GIB}\n", ""))
    check = result(run_doctor(stack, docker=docker, meminfo=lambda: None), "memory")

    assert check.status == WARN
    assert "recommended 8 GB" in check.summary


def test_memory_is_skipped_when_nothing_can_be_read(stack):
    docker = healthy_docker(totals=CommandResult(1, "", "daemon down"))
    check = result(run_doctor(stack, docker=docker, meminfo=lambda: None), "memory")

    assert check.status == SKIP


def test_memory_asks_the_daemon_only_when_proc_is_missing(stack):
    docker = healthy_docker()
    run_doctor(stack, docker=docker)

    assert ["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"] not in docker.calls


def test_parse_meminfo_reads_kib_and_swap():
    text = (
        "MemTotal:       16384000 kB\nMemFree:         1000000 kB\n"
        "MemAvailable:    8192000 kB\nSwapTotal:       2048000 kB\n"
        "SwapFree:        1024000 kB\nHugePages_Total:       0\n"
    )

    assert doctor.parse_meminfo(text) == MemInfo(
        total=16384000 * 1024,
        available=8192000 * 1024,
        swap_total=2048000 * 1024,
        swap_free=1024000 * 1024,
    )


def test_parse_meminfo_estimates_availability_on_kernels_without_memavailable():
    info = doctor.parse_meminfo(
        "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n"
    )

    assert info is not None
    assert info.available == 300 * 1024
    assert info.swap_total == 0


@pytest.mark.parametrize("text", ["", "garbage\n", "MemFree: 5 kB\n", "MemTotal: lots kB\n"])
def test_parse_meminfo_without_a_total_is_none(text):
    assert doctor.parse_meminfo(text) is None


# ─────────────────────────────────────────────────────────────────────────
# cpu
# ─────────────────────────────────────────────────────────────────────────


def test_cpu_reports_cores_and_load_per_core(stack):
    check = result(run_doctor(stack, cpu_count=lambda: 8, loadavg=lambda: (1.0, 2.0, 3.0)), "cpu")

    assert check.status == PASS
    assert check.details == {
        "source": "os",
        "cores": 8,
        "load1": 1.0,
        "load5": 2.0,
        "load15": 3.0,
        "load_per_core": 0.25,
    }
    assert check.summary == "8 core(s), load 1.00 2.00 3.00 (5 min: 0.25 per core)"


@pytest.mark.parametrize(
    ("cores", "load5", "expected"),
    [(8, 2.0, PASS), (8, 7.9, PASS), (8, 8.0, WARN), (4, 9.0, WARN), (1, 0.4, PASS)],
)
def test_cpu_thresholds_use_the_five_minute_load_per_core(stack, cores, load5, expected):
    check = result(
        run_doctor(stack, cpu_count=lambda: cores, loadavg=lambda: (0.0, load5, 0.0)), "cpu"
    )

    assert check.status == expected


def test_cpu_load_is_a_warning_and_never_fails_the_run(stack):
    report = run_doctor(stack, cpu_count=lambda: 2, loadavg=lambda: (40.0, 40.0, 40.0))

    assert result(report, "cpu").status == WARN
    assert report.exit_code == 0


def test_cpu_without_a_load_average_is_skipped_but_still_names_the_cores(stack):
    check = result(run_doctor(stack, loadavg=lambda: None), "cpu")

    assert check.status == SKIP
    assert check.details["cores"] == 8


def test_cpu_cores_fall_back_to_the_docker_daemon(stack):
    docker = healthy_docker(totals=CommandResult(0, f"4 {16 * GIB}\n", ""))
    check = result(run_doctor(stack, docker=docker, cpu_count=lambda: None), "cpu")

    assert check.status == PASS
    assert check.details["source"] == "docker_info"
    assert check.details["cores"] == 4


def test_cpu_is_skipped_when_the_core_count_is_unknown(stack):
    docker = healthy_docker(totals=CommandResult(1, "", "daemon down"))
    check = result(run_doctor(stack, docker=docker, cpu_count=lambda: None), "cpu")

    assert check.status == SKIP


# ─────────────────────────────────────────────────────────────────────────
# gpu
# ─────────────────────────────────────────────────────────────────────────


def test_gpu_is_skipped_before_setup(tmp_path, stack):
    report = doctor.run_checks(
        tmp_path / "never-set-up", stack["repo"], run=healthy_docker(), probes=probes(), now=NOW
    )

    assert result(report, "gpu").status == SKIP
    assert "not set up" in result(report, "gpu").summary


def test_gpu_is_skipped_when_localai_is_not_enabled(stack):
    set_env(stack, LOCALAI_IMAGE_VARIANT="nvidia-cuda-13")  # a leftover from an earlier setup
    docker = nvidia_docker()
    check = result(run_doctor(stack, docker=docker), "gpu")

    assert check.status == SKIP
    assert "not enabled" in check.summary
    assert not any(c[0] == "nvidia-smi" for c in docker.calls)


@pytest.mark.parametrize("variant", ["cpu", None])
def test_gpu_is_skipped_for_the_cpu_image(stack, variant):
    enable_localai(stack, variant)
    check = result(run_doctor(stack, docker=nvidia_docker()), "gpu")

    assert check.status == SKIP
    assert "CPU image" in check.summary


def test_gpu_unknown_variant_is_a_warning_naming_the_valid_ones(stack):
    enable_localai(stack, "tpu")
    check = result(run_doctor(stack), "gpu")

    assert check.status == WARN
    assert "tpu" in check.summary and "nvidia-cuda-13" in check.summary


def test_gpu_in_a_container_is_read_through_the_localai_container(stack):
    enable_localai(stack, "nvidia-cuda-13")
    docker = container_docker()
    report = run_doctor(stack, docker=docker, in_container=lambda: True)
    check = result(report, "gpu")

    assert check.status == PASS
    assert check.summary == "NVIDIA GeForce RTX 4090: 2.9/24.0 GiB VRAM, 12 % util, 54C"
    assert check.details["variant"] == "nvidia-cuda-13"
    assert check.details["nvidia_runtime"] is True
    assert check.details["gpus"][0]["driver"] == "560.35.03"
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))
    # Asked of the container that has the GPU, bounded from inside, and never of
    # a local `nvidia-smi`, which this container does not have.
    query = ["nvidia-smi", "--query-gpu=" + doctor._NVIDIA_QUERY, "--format=csv,noheader,nounits"]
    assert ["docker", "exec", "papaia-localai-1", "timeout", "8", *query] in docker.calls
    assert not any(c[0] == "nvidia-smi" for c in docker.calls)
    # The only thing exec'd is that one question.
    assert all(c[3:6] == ["timeout", "8", "nvidia-smi"] for c in docker.calls if c[1] == "exec")


@pytest.mark.parametrize("variant", ["nvidia-cuda-12", "nvidia-cuda-13"])
def test_gpu_in_a_container_covers_both_cuda_variants(stack, variant):
    check = gpu_in_a_container(stack, container_docker(), variant)

    assert check.status == PASS
    assert check.details["variant"] == variant


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("0, RTX 4090, 560.35, 24000, 21600, 3, 50", WARN),  # 90 % VRAM
        ("0, RTX 4090, 560.35, 24000, 21599, 3, 50", PASS),
        ("0, RTX 4090, 560.35, 24000, 1000, 3, 85", WARN),  # 85 C
        ("0, RTX 4090, 560.35, 24000, 1000, 100, 50", PASS),  # busy is not a problem
    ],
)
def test_gpu_in_a_container_is_judged_by_the_same_limits_as_on_the_host(stack, line, expected):
    check = gpu_in_a_container(stack, container_docker(line + "\n"))

    assert check.status == expected


@pytest.mark.parametrize("localai", [None, "exited"])
def test_gpu_in_a_container_without_a_running_localai_is_skipped_not_failed(stack, localai):
    docker = container_docker(localai=localai)
    check = gpu_in_a_container(stack, docker)

    assert check.status == SKIP
    assert "LocalAI is not running" in check.summary
    assert check.details["variant"] == "nvidia-cuda-13"
    assert not any(c[1] == "exec" for c in docker.calls)


def test_gpu_in_a_container_ignores_a_localai_service_of_an_add_on(stack):
    # Only the core stack's LocalAI counts: an add-on may name a service anything.
    stranger = ps_line("other-localai-1", "running", "Up", "localai", project="other")
    docker = FakeDocker(
        healthy_core() + [stranger], tools={"nvidia-smi": CommandResult(0, NVIDIA_ONE, "")}
    )

    check = gpu_in_a_container(stack, docker)

    assert check.status == SKIP
    assert not any(c[1] == "exec" for c in docker.calls)


@pytest.mark.parametrize(
    "answer",
    [
        CommandResult(127, "", "exec: \"timeout\": executable file not found in $PATH"),
        CommandResult(127, "", ""),
        CommandResult(126, "", "permission denied"),
    ],
)
def test_gpu_in_a_container_without_a_usable_tool_in_the_image_is_skipped(stack, answer):
    # Unlike a host, where a missing nvidia-smi means a missing driver, this says
    # only that the image has no tool to ask.
    check = gpu_in_a_container(stack, container_docker(answer))

    assert check.status == SKIP
    assert "cannot be run in the LocalAI container" in check.summary


@pytest.mark.parametrize(
    "refusal",
    [
        CommandResult(1, "", "Error response from daemon: container abc is not running\n"),
        CommandResult(
            1, "", "permission denied while trying to connect to the Docker daemon socket\n"
        ),
        CommandResult(1, "", "Cannot connect to the Docker daemon. Is the docker daemon running?"),
        CommandResult(125, "", "docker: unknown flag: --nope\n"),
    ],
)
def test_gpu_in_a_container_that_docker_refuses_to_exec_into_is_skipped(stack, refusal):
    docker = container_docker(exec_failure=refusal)
    check = gpu_in_a_container(stack, docker)

    assert check.status == SKIP
    assert "cannot reach the LocalAI container" in check.summary


@pytest.mark.parametrize(
    ("smi", "reason"),
    [
        (CommandResult(9, "No devices were found\n", ""), "No devices were found"),
        (CommandResult(1, "", "Failed to initialize NVML\n"), "Failed to initialize NVML"),
    ],
)
def test_gpu_in_a_container_still_fails_when_nvidia_smi_itself_reports_a_broken_driver(
    stack, smi, reason
):
    check = gpu_in_a_container(stack, container_docker(smi))

    assert check.status == FAIL
    assert reason in check.summary


def test_gpu_in_a_container_that_hangs_is_a_warning(stack):
    # `timeout` inside the container ends the hang and says so with 124.
    check = gpu_in_a_container(stack, container_docker(CommandResult(124, "", "")))

    assert check.status == WARN
    assert "timed out" in check.summary


def test_gpu_in_a_container_still_fails_for_a_missing_docker_runtime(stack):
    # The one host-level fact a container can ask the daemon for.
    docker = container_docker(runtimes='{"runc":{"path":"runc"}}')
    check = gpu_in_a_container(stack, docker)

    assert check.status == FAIL
    assert "'nvidia' runtime is not registered" in check.summary


@pytest.mark.parametrize("variant", ["hipblas", "intel", "vulkan"])
def test_gpu_in_a_container_stays_skipped_for_the_variants_without_a_tool_to_exec(stack, variant):
    docker = container_docker()
    check = gpu_in_a_container(stack, docker, variant)

    assert check.status == SKIP
    assert "inside a container" in check.summary
    assert check.details["variant"] == variant
    assert not any(c[1] == "exec" for c in docker.calls)


def test_gpu_on_a_host_still_asks_the_local_tool_and_never_execs(stack):
    enable_localai(stack, "nvidia-cuda-13")
    docker = nvidia_docker()
    check = result(run_doctor(stack, docker=docker), "gpu")

    assert check.status == PASS
    assert any(c[0] == "nvidia-smi" for c in docker.calls)
    assert not any(c[:2] == ["docker", "exec"] for c in docker.calls)


@pytest.mark.parametrize("variant", ["nvidia-cuda-12", "nvidia-cuda-13"])
def test_gpu_nvidia_reports_the_card_and_validates(stack, variant):
    enable_localai(stack, variant)
    report = run_doctor(stack, docker=nvidia_docker())
    check = result(report, "gpu")

    assert check.status == PASS
    assert check.summary == "NVIDIA GeForce RTX 4090: 2.9/24.0 GiB VRAM, 12 % util, 54C"
    assert check.details["variant"] == variant
    assert check.details["nvidia_runtime"] is True
    assert check.details["override_present"] is False
    assert check.details["gpus"] == [
        {
            "index": 0,
            "name": "NVIDIA GeForce RTX 4090",
            "driver": "560.35.03",
            "memory_total_mib": 24564,
            "memory_used_mib": 3012,
            "vram_percent": 12.3,
            "utilization_percent": 12,
            "temperature_c": 54,
        }
    ]
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))


def test_gpu_notes_whether_the_generated_override_exists(stack):
    enable_localai(stack, "nvidia-cuda-13")
    override = stack["config"] / "overrides" / "docker-compose.localai-gpu.override.yml"
    override.parent.mkdir(exist_ok=True)
    override.write_text("services: {}\n", encoding="utf-8")

    check = result(run_doctor(stack, docker=nvidia_docker()), "gpu")

    assert check.details["override_present"] is True


def test_gpu_probes_the_voice_variant_when_localai_does_not(stack):
    enable_voice(stack, "nvidia")

    check = result(run_doctor(stack, docker=nvidia_docker()), "gpu")

    assert check.status == PASS
    assert check.details["variant"] == "nvidia (voice)"


def test_gpu_skips_for_a_cpu_voice_variant(stack):
    enable_voice(stack, "cpu")

    check = result(run_doctor(stack), "gpu")

    assert check.status == SKIP


def test_gpu_notes_whether_the_voice_override_exists(stack):
    enable_voice(stack, "nvidia")
    override = stack["config"] / "overrides" / "docker-compose.voice-gpu.override.yml"
    override.parent.mkdir(exist_ok=True)
    override.write_text("services: {}\n", encoding="utf-8")

    check = result(run_doctor(stack, docker=nvidia_docker()), "gpu")

    assert check.details["override_present"] is True


def test_gpu_voice_is_not_measurable_from_a_container(stack):
    # Unlike LocalAI there is no container guaranteed to carry the vendor tools.
    enable_voice(stack, "nvidia")

    check = result(run_doctor(stack, docker=nvidia_docker(), in_container=lambda: True), "gpu")

    assert check.status == SKIP


def test_gpu_probes_both_engines_across_vendors(stack, tmp_path):
    # LocalAI on CUDA proves nothing about the TTS engine's ROCm demand: the
    # missing /dev/kfd must fail the check although nvidia-smi is happy.
    set_env(
        stack,
        COMPOSE_PROFILES=f"{PROFILES},localai,voice",
        LOCALAI_IMAGE_VARIANT="nvidia-cuda-12",
        VOICE_TTS_IMAGE_VARIANT="hipblas",
    )

    check = result(run_doctor(stack, docker=nvidia_docker(), dev_root=fake_dev(tmp_path)), "gpu")

    assert check.status == FAIL
    assert "the voice TTS engine cannot start" in check.summary
    assert check.details["other_accelerator"]["variant"] == "nvidia-cuda-12"


def test_gpu_collapses_matching_vendor_demands_into_one_probe(stack):
    set_env(
        stack,
        COMPOSE_PROFILES=f"{PROFILES},localai,voice",
        LOCALAI_IMAGE_VARIANT="nvidia-cuda-12",
        VOICE_TTS_IMAGE_VARIANT="nvidia",
    )

    check = result(run_doctor(stack, docker=nvidia_docker()), "gpu")

    assert check.status == PASS
    assert "other_accelerator" not in check.details


def test_gpu_voice_fails_below_the_cuda_floor_of_the_tts_image(stack):
    # The banner names the highest CUDA the driver supports; below the image's
    # floor the NVIDIA runtime refuses the container, so doctor must say so.
    enable_voice(stack, "nvidia")
    banner = "| NVIDIA-SMI 550.120   Driver Version: 550.120   CUDA Version: 12.4 |"

    check = result(run_doctor(stack, docker=nvidia_docker(smi=banner)), "gpu")

    assert check.status == FAIL
    assert "12.8" in check.summary
    assert check.details["cuda_version"] == "12.4"


def test_gpu_failures_name_the_voice_engine(stack, tmp_path):
    enable_voice(stack, "hipblas")

    check = result(run_doctor(stack, dev_root=fake_dev(tmp_path)), "gpu")

    assert check.status == FAIL
    assert "the voice TTS engine cannot start" in check.summary


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("0, RTX 4090, 560.35, 24000, 21600, 3, 50", WARN),  # 90 % VRAM
        ("0, RTX 4090, 560.35, 24000, 21599, 3, 50", PASS),
        ("0, RTX 4090, 560.35, 24000, 1000, 3, 85", WARN),  # 85 C
        ("0, RTX 4090, 560.35, 24000, 1000, 3, 84", PASS),
        ("0, RTX 4090, 560.35, 24000, 1000, 100, 50", PASS),  # busy is not a problem
    ],
)
def test_gpu_vram_and_temperature_warn_but_utilization_does_not(stack, line, expected):
    enable_localai(stack, "nvidia-cuda-13")
    report = run_doctor(stack, docker=nvidia_docker(line + "\n"))

    assert result(report, "gpu").status == expected
    assert report.exit_code == 0


def test_gpu_not_applicable_fields_are_left_empty_not_guessed(stack):
    enable_localai(stack, "nvidia-cuda-13")
    check = result(
        run_doctor(stack, docker=nvidia_docker("0, Tesla T4, 535.1, [N/A], [N/A], [N/A], [N/A]\n")),
        "gpu",
    )

    assert check.status == PASS
    gpu = check.details["gpus"][0]
    assert gpu["memory_total_mib"] is None and gpu["vram_percent"] is None
    assert gpu["utilization_percent"] is None and gpu["temperature_c"] is None
    assert check.summary == "Tesla T4"


def test_gpu_several_cards_are_listed_and_the_hot_one_is_named(stack):
    enable_localai(stack, "nvidia-cuda-13")
    smi = "0, RTX A6000, 560.35, 49140, 1000, 2, 40\n1, RTX A6000, 560.35, 49140, 48000, 99, 70\n"
    check = result(run_doctor(stack, docker=nvidia_docker(smi)), "gpu")

    assert check.status == WARN
    assert [g["index"] for g in check.details["gpus"]] == [0, 1]
    assert "GPU 1 VRAM 98 % used" in check.summary
    assert "GPU 0 VRAM" not in check.summary


def test_gpu_nvidia_without_the_driver_fails(stack):
    enable_localai(stack, "nvidia-cuda-13")
    docker = healthy_docker()  # no nvidia-smi on this host
    report = run_doctor(stack, docker=docker)
    check = result(report, "gpu")

    assert check.status == FAIL
    assert "driver is not installed" in check.summary
    assert report.exit_code == 2


@pytest.mark.parametrize(
    ("smi", "reason"),
    [
        (CommandResult(9, "No devices were found\n", ""), "No devices were found"),
        (CommandResult(1, "", "Failed to initialize NVML\n"), "Failed to initialize NVML"),
    ],
)
def test_gpu_nvidia_that_cannot_talk_to_the_driver_fails_with_its_message(stack, smi, reason):
    enable_localai(stack, "nvidia-cuda-13")
    check = result(run_doctor(stack, docker=nvidia_docker(smi)), "gpu")

    assert check.status == FAIL
    assert reason in check.summary


def test_gpu_nvidia_that_hangs_is_a_warning(stack):
    enable_localai(stack, "nvidia-cuda-13")
    check = result(
        run_doctor(stack, docker=nvidia_docker(CommandResult(124, "", "timed out"))), "gpu"
    )

    assert check.status == WARN
    assert "timed out" in check.summary


def test_gpu_nvidia_output_that_cannot_be_read_is_a_warning(stack):
    enable_localai(stack, "nvidia-cuda-13")
    check = result(run_doctor(stack, docker=nvidia_docker("a different format\n")), "gpu")

    assert check.status == WARN


@pytest.mark.parametrize(
    "runtimes",
    [
        '{"runc":{"path":"runc"}}',
        # `nvidia` only inside a value: Docker's runtime entries carry long annotations.
        '{"runc":{"path":"runc","status":{"note":"works with nvidia hardware"}}}',
    ],
)
def test_gpu_nvidia_runtime_missing_from_docker_fails(stack, runtimes):
    enable_localai(stack, "nvidia-cuda-13")
    docker = nvidia_docker(runtimes=runtimes)
    check = result(run_doctor(stack, docker=docker), "gpu")

    assert check.status == FAIL
    assert "Container Toolkit" in check.summary
    assert check.details["nvidia_runtime"] is False
    assert check.details["gpus"]  # what was measured is not thrown away


def test_gpu_nvidia_runtime_that_cannot_be_asked_is_not_held_against_the_host(stack):
    enable_localai(stack, "nvidia-cuda-13")
    docker = nvidia_docker()
    docker.runtimes = CommandResult(1, "", "daemon down")
    check = result(run_doctor(stack, docker=docker), "gpu")

    assert check.status == PASS
    assert check.details["nvidia_runtime"] is None


def test_gpu_nvidia_runtime_output_that_is_not_json_is_not_held_against_the_host(stack):
    enable_localai(stack, "nvidia-cuda-13")
    check = result(run_doctor(stack, docker=nvidia_docker(runtimes="not json")), "gpu")

    assert check.status == PASS
    assert check.details["nvidia_runtime"] is None


def test_gpu_amd_without_the_rocm_driver_fails(stack, tmp_path):
    enable_localai(stack, "hipblas")
    check = result(run_doctor(stack, docker=nvidia_docker(), dev_root=fake_dev(tmp_path)), "gpu")

    assert check.status == FAIL
    assert "/dev/kfd" in check.summary


def test_gpu_amd_reports_vram_use_and_prefers_the_edge_temperature(stack, tmp_path):
    enable_localai(stack, "hipblas")
    check = result(
        run_doctor(stack, docker=nvidia_docker(), dev_root=fake_dev(tmp_path, kfd=True)), "gpu"
    )

    assert check.status == PASS
    assert check.details["gpus"] == [
        {
            "index": 0,
            "name": None,
            "driver": None,
            "memory_total_mib": 16368,
            "memory_used_mib": 1024,
            "vram_percent": 6.3,
            "utilization_percent": 7,
            "temperature_c": 41,
        }
    ]
    assert check.summary == "GPU 0: 1.0/16.0 GiB VRAM, 7 % util, 41C"


@pytest.mark.parametrize(
    ("smi", "reason"),
    [
        (not_found("rocm-smi"), "not installed"),
        (CommandResult(0, "not json", ""), "unreadable"),
        (CommandResult(0, '{"card0": {"Something else": "1"}}', ""), "unreadable"),
        (CommandResult(1, "", "ROCm error"), "unreadable"),
    ],
)
def test_gpu_amd_without_readable_figures_passes_with_a_note(stack, tmp_path, smi, reason):
    enable_localai(stack, "hipblas")
    docker = healthy_docker(tools={"rocm-smi": smi})
    check = result(run_doctor(stack, docker=docker, dev_root=fake_dev(tmp_path, kfd=True)), "gpu")

    assert check.status == PASS
    assert check.details["utilization_measured"] is False
    assert reason in check.summary


def test_gpu_amd_that_hangs_is_a_warning(stack, tmp_path):
    enable_localai(stack, "hipblas")
    docker = healthy_docker(tools={"rocm-smi": CommandResult(124, "", "timed out")})
    check = result(run_doctor(stack, docker=docker, dev_root=fake_dev(tmp_path, kfd=True)), "gpu")

    assert check.status == WARN


def test_gpu_intel_needs_a_render_node(stack, tmp_path):
    enable_localai(stack, "intel")

    present = result(run_doctor(stack, dev_root=fake_dev(tmp_path, render_node=True)), "gpu")
    missing = result(run_doctor(stack, dev_root=fake_dev(tmp_path / "other")), "gpu")

    assert present.status == PASS
    assert "not measured" in present.summary
    assert missing.status == FAIL
    assert "/dev/dri" in missing.summary


def test_gpu_vulkan_without_a_render_node_falls_back_to_the_cpu_with_a_warning(stack, tmp_path):
    enable_localai(stack, "vulkan")

    present = result(run_doctor(stack, dev_root=fake_dev(tmp_path, render_node=True)), "gpu")
    missing = result(run_doctor(stack, dev_root=fake_dev(tmp_path / "other")), "gpu")

    assert present.status == PASS
    assert missing.status == WARN
    assert "falls back to the CPU" in missing.summary


def test_parse_nvidia_smi_keeps_a_comma_inside_the_name():
    gpus = doctor.parse_nvidia_smi("2, Odd, Card Name, 535.1, 8192, 100, 5, 33\n")

    assert gpus[0]["name"] == "Odd, Card Name"
    assert gpus[0]["driver"] == "535.1"
    assert gpus[0]["memory_total_mib"] == 8192
    assert gpus[0]["index"] == 2


def test_parse_nvidia_smi_drops_lines_that_do_not_fit():
    assert doctor.parse_nvidia_smi("\nNVIDIA-SMI has failed\nx, y, z\n") == []


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_parse_nvidia_smi_treats_non_finite_numbers_as_unavailable(value):
    gpus = doctor.parse_nvidia_smi(f"0, Card, 535.1, 8192, 100, {value}, 50\n")

    assert gpus[0]["utilization_percent"] is None


def test_parse_rocm_smi_orders_cards_numerically():
    card = {"VRAM Total Memory (B)": "1048576", "VRAM Total Used Memory (B)": "0"}
    gpus = doctor.parse_rocm_smi(json.dumps({"card10": card, "card2": card, "system": {}}))

    assert [g["index"] for g in gpus] == [2, 10]


# ─────────────────────────────────────────────────────────────────────────
# time_sync
# ─────────────────────────────────────────────────────────────────────────


def test_time_sync_passes_when_the_clock_is_synchronized(stack):
    check = result(run_doctor(stack), "time_sync")

    assert check.status == PASS
    assert check.details == {"ntp_synchronized": True}


def test_time_sync_warns_when_the_clock_drifts_but_does_not_fail_the_run(stack):
    docker = healthy_docker(tools={"timedatectl": CommandResult(0, "no\n", "")})
    report = run_doctor(stack, docker=docker)

    assert result(report, "time_sync").status == WARN
    assert result(report, "time_sync").details == {"ntp_synchronized": False}
    assert report.exit_code == 0


@pytest.mark.parametrize(
    "answer",
    [
        not_found("timedatectl"),
        CommandResult(1, "", "System has not been booted with systemd"),
        CommandResult(0, "maybe\n", ""),
    ],
)
def test_time_sync_is_skipped_where_the_clock_state_cannot_be_read(stack, answer):
    docker = healthy_docker(tools={"timedatectl": answer})

    assert result(run_doctor(stack, docker=docker), "time_sync").status == SKIP


def test_time_sync_in_a_container_reads_the_kernel_clock_and_never_asks_timedatectl(stack):
    docker = healthy_docker()
    check = result(
        run_doctor(
            stack,
            docker=docker,
            in_container=lambda: True,
            kernel_clock_synchronized=lambda: True,
        ),
        "time_sync",
    )

    assert check.status == PASS
    assert check.summary == "system clock is synchronized"
    assert check.details == {"ntp_synchronized": True}
    assert not any(c[0] == "timedatectl" for c in docker.calls)


def test_time_sync_in_a_container_warns_when_the_kernel_clock_is_not_synchronized(stack):
    report = run_doctor(
        stack, in_container=lambda: True, kernel_clock_synchronized=lambda: False
    )
    check = result(report, "time_sync")

    assert check.status == WARN
    assert check.details == {"ntp_synchronized": False}
    assert "not synchronized" in check.summary
    assert report.exit_code == 0


def test_time_sync_in_a_container_is_skipped_where_adjtimex_cannot_be_read(stack):
    check = result(
        run_doctor(stack, in_container=lambda: True, kernel_clock_synchronized=lambda: None),
        "time_sync",
    )

    assert check.status == SKIP
    assert "adjtimex" in check.summary
    assert check.details == {}


def test_time_sync_on_a_host_leaves_the_kernel_probe_alone(stack):
    def forbidden() -> bool | None:
        raise AssertionError("the host path asks timedatectl")

    check = result(run_doctor(stack, kernel_clock_synchronized=forbidden), "time_sync")

    assert check.status == PASS


# The probe itself. The layout and the real call only exist on 64-bit Linux; the
# judgement and the ways it gives up are tested against a stand-in everywhere
# the guard lets them through.
LINUX_64 = sys.platform.startswith("linux") and ctypes.sizeof(ctypes.c_long) == 8
needs_linux_64 = pytest.mark.skipif(not LINUX_64, reason="struct timex of the 64-bit Linux ABI")


class FakeAdjtimex:
    """`libc.adjtimex`, filling in the one field the probe reads."""

    def __init__(self, maxerror: int = 0, returns: int = 0):
        self.maxerror, self.returns = maxerror, returns
        self.argtypes = None
        self.restype = None
        self.calls = 0

    def __call__(self, pointer):
        self.calls += 1
        pointer._obj.maxerror = self.maxerror
        return self.returns


def fake_libc(monkeypatch, adjtimex) -> None:
    monkeypatch.setattr(
        doctor.ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace(adjtimex=adjtimex)
    )


@needs_linux_64
def test_the_timex_buffer_is_as_large_as_the_kernel_writes():
    assert ctypes.sizeof(doctor._Timex) == 208
    # modes, four bytes of padding, offset, freq, then maxerror.
    assert doctor._Timex.maxerror.offset == 24


@needs_linux_64
@pytest.mark.parametrize(
    ("maxerror", "synchronized"),
    [
        (0, True),
        (55_506, True),  # a host disciplined by NTP, as measured on one
        (15_999_999, True),
        (16_000_000, False),  # what the kernel starts at, and keeps until NTP lowers it
        (16_000_001, False),
    ],
)
def test_the_kernel_clock_is_judged_by_maxerror_the_way_systemd_does(
    monkeypatch, maxerror, synchronized
):
    adjtimex = FakeAdjtimex(maxerror)
    fake_libc(monkeypatch, adjtimex)

    assert doctor._kernel_clock_synchronized() is synchronized
    assert adjtimex.calls == 1


@needs_linux_64
def test_the_kernel_clock_probe_only_ever_reads(monkeypatch):
    seen = []

    class Recording(FakeAdjtimex):
        def __call__(self, pointer):
            seen.append(pointer._obj.modes)
            return super().__call__(pointer)

    fake_libc(monkeypatch, Recording())
    doctor._kernel_clock_synchronized()

    # `modes` zero is the read-only form: anything else would set the clock.
    assert seen == [0]


@needs_linux_64
def test_the_kernel_clock_probe_gives_up_when_the_call_is_refused(monkeypatch):
    fake_libc(monkeypatch, FakeAdjtimex(returns=-1))

    assert doctor._kernel_clock_synchronized() is None


@needs_linux_64
def test_the_kernel_clock_probe_gives_up_without_adjtimex_in_the_c_library(monkeypatch):
    monkeypatch.setattr(doctor.ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace())

    assert doctor._kernel_clock_synchronized() is None


@needs_linux_64
def test_the_kernel_clock_probe_gives_up_when_the_c_library_cannot_be_loaded(monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError("no libc")

    monkeypatch.setattr(doctor.ctypes, "CDLL", refuse)

    assert doctor._kernel_clock_synchronized() is None


def test_the_kernel_clock_probe_is_not_attempted_off_linux(monkeypatch):
    monkeypatch.setattr(doctor, "sys", SimpleNamespace(platform="win32"))

    def fail(*args, **kwargs):
        raise AssertionError("the C library is not touched off Linux")

    monkeypatch.setattr(doctor.ctypes, "CDLL", fail)

    assert doctor._kernel_clock_synchronized() is None


@needs_linux_64
def test_the_real_kernel_clock_probe_answers_or_declines_but_never_raises():
    assert doctor._kernel_clock_synchronized() in (True, False, None)


# ─────────────────────────────────────────────────────────────────────────
# ports
# ─────────────────────────────────────────────────────────────────────────


def test_ports_are_taken_from_the_compose_files_and_the_env(stack):
    set_env(stack, KEYCLOAK_EXT_PORT="8110", HOST_IP="0.0.0.0")
    probed: list[tuple[str, int]] = []

    def connect(host, port):
        probed.append((host, port))
        return False

    check = result(run_doctor(stack, connect=connect), "ports")

    assert check.status == PASS
    assert probed == [("127.0.0.1", 8110)]
    assert check.details["ports"][0]["services"] == ["keycloak"]


def test_a_port_held_by_this_installation_is_fine(stack):
    set_env(stack, KEYCLOAK_EXT_PORT="8110")
    check = result(run_doctor(stack, connect=lambda host, port: port == 8110), "ports")

    assert check.status == PASS
    assert check.details["ports"][0]["holder"] == "papaia-keycloak-1"
    assert "held" in check.summary


def test_a_port_held_by_something_else_fails(stack):
    set_env(stack, KEYCLOAK_EXT_PORT="9999")  # not the port our container publishes
    check = result(run_doctor(stack, connect=lambda host, port: port == 9999), "ports")

    assert check.status == FAIL
    assert "9999" in check.summary and "keycloak" in check.summary


def test_a_busy_port_is_only_a_warning_when_docker_cannot_say_whose_it_is(stack):
    set_env(stack, KEYCLOAK_EXT_PORT="8110")
    docker = healthy_docker(ps_result=CommandResult(1, "", "no daemon"))
    check = result(run_doctor(stack, docker=docker, connect=lambda host, port: True), "ports")

    assert check.status == WARN


def test_a_fixed_bind_address_in_the_compose_file_is_the_one_probed(stack):
    set_env(stack, KEYCLOAK_EXT_PORT="8110", HOST_IP="192.0.2.10")
    stack_repo_compose = stack["repo"] / "src" / "infra" / "keycloak" / "docker-compose.yml"
    stack_repo_compose.write_text(
        stack_repo_compose.read_text(encoding="utf-8").replace("${HOST_IP:-0.0.0.0}", "127.0.0.1"),
        encoding="utf-8",
    )
    probed: list[str] = []
    result(run_doctor(stack, connect=lambda host, port: probed.append(host) or False), "ports")

    assert probed == ["127.0.0.1"]


def test_unresolvable_port_variables_are_ignored(stack):
    # KEYCLOAK_EXT_PORT is not set anywhere: the entry cannot be resolved.
    (stack["config"] / ".env").write_text(
        "COMPOSE_PROJECT_NAME=papaia\nCOMPOSE_PROFILES=keycloak\n", encoding="utf-8"
    )
    check = result(run_doctor(stack), "ports")

    assert check.status == SKIP
    assert "no published ports" in check.summary


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("80:80", ("", 80)),
        ("0.0.0.0:8110:8443", ("0.0.0.0", 8110)),
        ("127.0.0.1:8181:81", ("127.0.0.1", 8181)),
        ("${HOST_IP:-0.0.0.0}:${P}:3080", ("0.0.0.0", 8000)),
        ("8000:8000/udp", ("", 8000)),
        ("8080", None),  # ephemeral host port
        ("8000-8002:8000-8002", None),  # range
        ("${UNSET}:3080", None),
        # The edge: its own bind address falls back to HOST_IP.
        (
            "${INGRESS_HOST_IP:-${HOST_IP:-0.0.0.0}}:${INGRESS_HTTPS_EXT_PORT:-443}:443",
            ("0.0.0.0", 443),
        ),
        ("${INGRESS_HOST_IP:-${H:-0.0.0.0}}:${P}:80", ("10.0.0.1", 8000)),
    ],
)
def test_published_host_port_parsing(entry, expected):
    assert doctor._published_host_port(entry, {"P": "8000", "H": "10.0.0.1"}) == expected


# ─────────────────────────────────────────────────────────────────────────
# dns
# ─────────────────────────────────────────────────────────────────────────


def test_public_hostnames_are_looked_up(stack):
    set_env(
        stack, PAPAIA_HOST="https://papaia.example.org", AUTH_HOST="https://auth.example.org:8110"
    )
    asked: list[str] = []

    def resolve(host):
        asked.append(host)
        return doctor.RESOLVED

    check = result(run_doctor(stack, resolve=resolve), "dns")

    assert check.status == PASS
    assert asked == ["papaia.example.org", "auth.example.org"]


def test_the_qdrant_hostname_is_looked_up_only_while_the_profile_is_active(stack):
    set_env(stack, QDRANT_PUBLIC_URL="https://qdrant.example.org")
    asked: list[str] = []
    run_doctor(stack, resolve=lambda host: asked.append(host) or doctor.RESOLVED)
    assert "qdrant.example.org" not in asked, "profile rag is not active"

    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},rag")
    asked.clear()
    check = result(
        run_doctor(stack, resolve=lambda host: asked.append(host) or doctor.RESOLVED), "dns"
    )

    assert check.status == PASS
    assert "qdrant.example.org" in asked


def test_a_name_that_does_not_resolve_is_a_warning(stack):
    set_env(stack, PAPAIA_HOST="https://gone.example.org")
    check = result(run_doctor(stack, resolve=lambda host: doctor.NOT_FOUND), "dns")

    assert check.status == WARN
    assert "gone.example.org" in check.summary


def test_an_unreachable_resolver_skips_instead_of_warning(stack):
    set_env(stack, PAPAIA_HOST="https://papaia.example.org")
    check = result(run_doctor(stack, resolve=lambda host: doctor.UNAVAILABLE), "dns")

    assert check.status == SKIP
    assert "offline" in check.summary


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8000",
        "http://host.docker.internal",
        "http://127.0.0.1:8080",
        "http://192.168.1.10",
        "http://papaia",  # single label
        "http://[::1]:8000",
        "",
    ],
)
def test_local_names_are_not_looked_up(url):
    assert doctor._public_hostname(url) is None


def test_only_hostnames_of_active_profiles_are_checked(stack):
    set_env(stack, LITELLM_PUBLIC_URL="https://litellm.example.org")  # litellm is not active
    asked: list[str] = []
    run_doctor(stack, resolve=lambda host: asked.append(host) or doctor.RESOLVED)

    assert "litellm.example.org" not in asked


def test_the_external_oidc_issuer_is_checked_for_external_oidc(stack):
    set_env(stack, AUTH_PROVIDER="external_oidc", OIDC_ISSUER="https://idp.example.org/realms/x")
    asked: list[str] = []
    run_doctor(stack, resolve=lambda host: asked.append(host) or doctor.RESOLVED)

    assert asked == ["idp.example.org"]


# ─────────────────────────────────────────────────────────────────────────
# certs
# ─────────────────────────────────────────────────────────────────────────


def _cert_days(days_by_name: dict[str, int]):
    def enddate(path, run):
        return NOW + timedelta(days=days_by_name[path.name], hours=1)

    return enddate


def test_certs_report_days_until_expiry(stack):
    add_certs(stack, "local-ca.crt", "keycloak.crt")
    check = result(
        run_doctor(stack, cert_enddate=_cert_days({"local-ca.crt": 3000, "keycloak.crt": 200})),
        "certs",
    )

    assert check.status == PASS
    assert "certs/keycloak.crt expires in 200 day(s)" in check.summary
    days = {c["path"]: c["days_left"] for c in check.details["certificates"]}
    assert days == {"certs/keycloak.crt": 200, "certs/local-ca.crt": 3000}


@pytest.mark.parametrize(
    ("days", "expected"),
    [(365, PASS), (30, PASS), (29, WARN), (7, WARN), (6, FAIL), (0, FAIL), (-3, FAIL)],
)
def test_cert_thresholds(stack, days, expected):
    add_certs(stack, "keycloak.crt")
    check = result(run_doctor(stack, cert_enddate=_cert_days({"keycloak.crt": days})), "certs")

    assert check.status == expected


def test_an_expired_certificate_says_so(stack):
    add_certs(stack, "keycloak.crt")
    check = result(run_doctor(stack, cert_enddate=_cert_days({"keycloak.crt": -3})), "certs")

    assert "expired 3 day(s) ago" in check.summary


def test_lets_encrypt_certificates_on_disk_are_included(stack):
    live = stack["config"] / "infra" / "nginx" / "nginx-letsencrypt" / "live" / "npm-1"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    check = result(
        run_doctor(stack, cert_enddate=lambda path, run: NOW + timedelta(days=12)), "certs"
    )

    assert check.status == WARN
    assert check.details["certificates"][0]["path"].endswith("live/npm-1/fullchain.pem")


def add_pki_certs(stack) -> None:
    """Files of the platform PKI (docs/pki.md) and the trust bundle, as `pki-issue` and
    `pki-import-bundle` leave them."""
    root = stack["config"] / "pki"
    for rel in (
        "ca/ca.crt",
        "core/papaia-lifecycle/tls.crt",
        "core/papaia-lifecycle/client.crt",
        "core/papaia-lifecycle/ca.crt",
    ):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    trust = stack["config"] / "certs" / "trust"
    trust.mkdir(parents=True)
    (trust / "ca-bundle.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")


def test_certificates_of_the_platform_pki_are_checked(stack):
    add_pki_certs(stack)
    check = result(run_doctor(stack), "certs")

    paths = sorted(c["path"] for c in check.details["certificates"])
    assert paths == [
        "certs/trust/ca-bundle.pem",
        "pki/ca/ca.crt",
        "pki/core/papaia-lifecycle/client.crt",
        "pki/core/papaia-lifecycle/tls.crt",
    ]


def test_an_expired_service_certificate_of_the_platform_pki_fails_the_check(stack):
    add_pki_certs(stack)

    def enddate(path, run):
        days = -2 if path.name == "client.crt" else 300
        return NOW + timedelta(days=days, hours=1)

    check = result(run_doctor(stack, cert_enddate=enddate), "certs")

    assert check.status == FAIL
    assert "pki/core/papaia-lifecycle/client.crt expired 2 day(s) ago" in check.summary


def test_a_certificate_set_aside_for_a_name_conflict_is_shown_as_a_warning(stack):
    add_pki_certs(stack)
    held = stack["config"] / "pki" / "studio" / "studio-db" / "tls.crt.held"
    held.parent.mkdir(parents=True)
    held.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    check = result(run_doctor(stack, cert_enddate=lambda path, run: NOW + timedelta(days=80)),
                   "certs")
    item = next(c for c in check.details["certificates"] if c["path"].endswith("tls.crt.held"))
    assert item["status"] == WARN and "name conflict" in item["note"]


def test_no_certificates_means_skip(stack):
    assert result(run_doctor(stack), "certs").status == SKIP


def test_a_private_key_in_the_mounted_certs_folder_fails_the_check(stack):
    # certs/ is mounted into many services; a key there is readable in all of them. Up to
    # 1.13 the keys of Keycloak's TLS sat there, until a render moves them to keys/.
    add_certs(stack, "keycloak.crt")
    (stack["config"] / "certs" / "keycloak.key").write_text("key\n", encoding="utf-8")
    check = result(run_doctor(stack, cert_enddate=_cert_days({"keycloak.crt": 365})), "certs")

    assert check.status == FAIL
    assert "certs/keycloak.key" in check.summary
    assert check.details["private_keys"] == ["certs/keycloak.key"]
    assert check.details["certificates"][0]["status"] == PASS


def test_keys_in_their_own_folder_leave_the_check_alone(stack):
    add_certs(stack, "keycloak.crt")
    keys = stack["config"] / "keys"
    keys.mkdir()
    (keys / "keycloak.key").write_text("key\n", encoding="utf-8")
    check = result(run_doctor(stack, cert_enddate=_cert_days({"keycloak.crt": 365})), "certs")

    assert check.status == PASS
    assert "private_keys" not in check.details


def test_unreadable_certificates_skip_the_check_with_the_reason(stack):
    add_certs(stack, "keycloak.crt")

    def broken(path, run):
        raise CertReadError("openssl not found")

    check = result(run_doctor(stack, cert_enddate=broken), "certs")

    assert check.status == SKIP
    assert "openssl not found" in check.summary


def test_cert_enddate_parses_openssl_output():
    def run(cmd, timeout):
        assert cmd[:2] == ["openssl", "x509"]
        return CommandResult(0, "notAfter=Sep  7 10:15:00 2036 GMT\n", "")

    assert doctor._cert_enddate(Path("x.crt"), run) == datetime(
        2036, 9, 7, 10, 15, tzinfo=NOW.tzinfo
    )


def test_cert_enddate_reports_missing_openssl_and_bad_files():
    with pytest.raises(CertReadError, match="openssl not found"):
        doctor._cert_enddate(Path("x"), lambda cmd, t: CommandResult(127, "", "not found"))
    with pytest.raises(CertReadError, match="unable to load certificate"):
        doctor._cert_enddate(
            Path("x"), lambda cmd, t: CommandResult(1, "", "unable to load certificate\n")
        )
    with pytest.raises(CertReadError, match="unexpected date format"):
        doctor._cert_enddate(
            Path("x"), lambda cmd, t: CommandResult(0, "notAfter=tomorrow-ish\n", "")
        )


# ─────────────────────────────────────────────────────────────────────────
# addon_compat
# ─────────────────────────────────────────────────────────────────────────


def test_compatible_addons_pass(stack):
    check = result(run_doctor(stack), "addon_compat")

    assert check.status == PASS
    assert check.details["addons"][0]["compat_status"] == "OK"


def test_incompatible_addon_fails_in_enforce_mode(stack):
    (stack["addon"] / "papaia-app.yaml").write_text(
        'name: paperless\npapaia_compat: ">=99.0.0"\n', encoding="utf-8"
    )
    check = result(run_doctor(stack), "addon_compat")

    assert check.status == FAIL
    assert "paperless: INCOMPATIBLE" in check.summary


def test_incompatible_addon_is_a_warning_in_warn_mode(stack, monkeypatch):
    (stack["addon"] / "papaia-app.yaml").write_text(
        'name: paperless\npapaia_compat: ">=99.0.0"\n', encoding="utf-8"
    )
    monkeypatch.setenv("PAPAIA_COMPAT_MODE", "warn")
    check = result(run_doctor(stack), "addon_compat")

    assert check.status == WARN
    assert check.details["mode"] == "warn"


def test_addon_without_a_requirement_is_unknown_and_warns(stack):
    (stack["addon"] / "papaia-app.yaml").write_text("name: paperless\n", encoding="utf-8")

    assert result(run_doctor(stack), "addon_compat").status == WARN


def test_addon_with_a_missing_manifest_is_an_error_and_fails(stack):
    (stack["addon"] / "papaia-app.yaml").unlink()
    check = result(run_doctor(stack), "addon_compat")

    assert check.status == FAIL
    assert "ERROR" in check.summary


def test_addon_compat_gives_the_verdict_addon_check_gives(stack, capsys):
    """Folded in, not duplicated: both go through evaluate_active_addons."""
    (stack["addon"] / "papaia-app.yaml").write_text(
        'name: paperless\npapaia_compat: ">=99.0.0"\n', encoding="utf-8"
    )
    code = cli.main(
        [
            "--repo-root",
            str(stack["repo"]),
            "--config-dir",
            str(stack["config"]),
            "addon-check",
            "--json",
        ]
    )
    verdict = json.loads(capsys.readouterr().out)[0]

    check = result(run_doctor(stack), "addon_compat")
    assert (code, verdict["status"]) == (2, "INCOMPATIBLE")
    assert check.details["addons"][0]["compat_status"] == verdict["status"]
    assert check.details["addons"][0]["reason"] == verdict["reason"]


def test_no_active_addons_passes(stack):
    deployment_file = stack["config"] / "deployment.yaml"
    deployment_file.write_text("addons: []\n", encoding="utf-8")

    assert result(run_doctor(stack), "addon_compat").status == PASS


# ─────────────────────────────────────────────────────────────────────────
# container_health
# ─────────────────────────────────────────────────────────────────────────


def test_unhealthy_and_stopped_modules_fail(stack):
    live = [
        line.replace("Up 2 hours (healthy)", "Up 2 hours (unhealthy)", 1) for line in healthy_core()
    ]
    check = result(run_doctor(stack, docker=FakeDocker(live + healthy_addon())), "container_health")

    assert check.status == FAIL
    assert "keycloak (unhealthy)" in check.summary


def test_a_never_started_module_is_only_a_warning(stack):
    live = [line for line in healthy_core() if "oauth2-proxy" not in line]
    check = result(run_doctor(stack, docker=FakeDocker(live + healthy_addon())), "container_health")

    assert check.status == WARN
    assert "auth (missing)" in check.summary


def test_a_container_of_a_profile_that_is_off_is_a_warning(stack):
    # `localai` is not among the stack's profiles, but its container still runs.
    live = healthy_core() + [
        ps_line(
            "papaia-localai-1", "running", "Up 2 hours", "localai", "papaia-localai",
            "inference-engine",
        )  # fmt: skip
    ]
    check = result(run_doctor(stack, docker=FakeDocker(live + healthy_addon())), "container_health")

    assert check.status == WARN
    assert "running although their profile is off: localai (localai)" in check.summary
    assert "papaia-ctl start" in check.summary


def test_docker_unreachable_is_a_warning_not_an_outage(stack):
    docker = healthy_docker(ps_result=CommandResult(1, "", "Cannot connect to the Docker daemon"))
    check = result(run_doctor(stack, docker=docker), "container_health")

    assert check.status == WARN
    assert "unknown" in check.summary


def test_container_health_reuses_one_status_reading(stack):
    docker = healthy_docker()
    run_doctor(stack, docker=docker)

    assert sum(1 for c in docker.calls if c[:3] == ["docker", "ps", "-a"]) == 1


# ─────────────────────────────────────────────────────────────────────────
# before setup, and read-only
# ─────────────────────────────────────────────────────────────────────────


def test_doctor_works_before_setup(tmp_path, stack):
    nowhere = tmp_path / "never-set-up"
    # A host of the smallest size profile (8 cores, 32 GB): the size check passes.
    docker = healthy_docker(totals=CommandResult(0, f"8 {32 * GIB}\n", ""))
    report = doctor.run_checks(nowhere, stack["repo"], run=docker, probes=probes(), now=NOW)

    by_name = {c.name: c.status for c in report.checks}
    assert by_name["docker_version"] == PASS
    assert by_name["disk_space"] == PASS
    # The host checks do not depend on the installation's configuration, except
    # the GPU one, which needs to know the configured LocalAI variant.
    assert by_name["memory"] == PASS
    assert by_name["cpu"] == PASS
    assert by_name["profile_size"] == PASS
    assert by_name["time_sync"] == PASS
    assert by_name["gpu"] == SKIP
    assert by_name["ports"] == SKIP
    assert by_name["dns"] == SKIP
    assert by_name["certs"] == SKIP
    assert by_name["addon_compat"] == SKIP
    assert by_name["container_health"] == SKIP
    assert report.exit_code == 0
    assert not nowhere.exists()


def _tree_state(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


@pytest.mark.parametrize("variant", ["nvidia-cuda-13", "hipblas"])
def test_doctor_writes_nothing(stack, tmp_path, variant):
    set_env(stack, KEYCLOAK_EXT_PORT="8110", PAPAIA_HOST="https://papaia.example.org")
    add_certs(stack, "local-ca.crt")
    enable_localai(stack, variant)
    dev = fake_dev(tmp_path, kfd=True)
    before = _tree_state(tmp_path)
    docker = nvidia_docker()
    run_doctor(stack, docker=docker, dev_root=dev)

    assert _tree_state(tmp_path) == before
    # Reads only: `docker` queries and the three host tools, each asked a question.
    allowed = {
        ("docker", "ps"),
        ("docker", "inspect"),
        ("docker", "version"),
        ("docker", "compose"),
        ("docker", "info"),
        ("docker", "system"),
        ("nvidia-smi", "--query-gpu=" + doctor._NVIDIA_QUERY),
        ("rocm-smi", "--showmeminfo"),
        ("timedatectl", "show"),
    }
    assert {tuple(c[:2]) for c in docker.calls} <= allowed
    # `docker system` also holds `prune`; only `df` is a read.
    assert all(c[2] == "df" for c in docker.calls if c[:2] == ["docker", "system"])


# ─────────────────────────────────────────────────────────────────────────
# output and CLI
# ─────────────────────────────────────────────────────────────────────────


def test_table_lists_every_check_and_a_summary_line(stack):
    table = doctor.format_table(run_doctor(stack))

    for name in doctor.CHECK_NAMES:
        assert name in table
    assert table.splitlines()[-1].endswith("skip")
    assert "pass," in table.splitlines()[-1]


def test_json_carries_what_the_table_shows(stack):
    report = run_doctor(stack)
    document = json.loads(doctor.to_json(report))

    assert [c["name"] for c in document["checks"]] == list(doctor.CHECK_NAMES)
    assert document["summary"] == report.summary
    assert document["ok"] is True
    table = doctor.format_table(report)
    for check in document["checks"]:
        assert check["summary"] in table


def _run_cli(stack, monkeypatch, docker, *args):
    monkeypatch.setattr(status, "run_command", docker)
    monkeypatch.setattr(doctor, "Probes", lambda: probes())
    return cli.main(
        ["--repo-root", str(stack["repo"]), "--config-dir", str(stack["config"]), "doctor", *args]
    )


def test_cli_exit_code_and_json_for_a_healthy_installation(stack, monkeypatch, capsys):
    code = _run_cli(stack, monkeypatch, healthy_docker(), "--json")

    document = json.loads(capsys.readouterr().out)
    assert code == 0
    assert document["ok"] is True


def test_cli_exits_2_when_a_check_fails(stack, monkeypatch, capsys):
    docker = healthy_docker(engine=CommandResult(1, "", "no daemon"))
    code = _run_cli(stack, monkeypatch, docker, "--json")

    document = json.loads(capsys.readouterr().out)
    assert code == 2
    assert document["ok"] is False
    assert document["summary"]["fail"] >= 1


def test_cli_skip_flag_accepts_repeated_and_comma_separated_values(stack, monkeypatch, capsys):
    code = _run_cli(
        stack, monkeypatch, healthy_docker(), "--json", "--skip=dns,certs", "--skip=ports"
    )

    statuses = {c["name"]: c["summary"] for c in json.loads(capsys.readouterr().out)["checks"]}
    assert code == 0
    assert [n for n, s in statuses.items() if s == "skipped (--skip)"] == ["ports", "dns", "certs"]


def test_cli_unknown_skip_name_exits_2_with_the_valid_names_on_stderr(stack, monkeypatch, capsys):
    code = _run_cli(stack, monkeypatch, healthy_docker(), "--skip=nope")

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "nope" in captured.err and "docker_version" in captured.err


# ─────────────────────────────────────────────────────────────────────────
# smtp
# ─────────────────────────────────────────────────────────────────────────

QUEUE_EMPTY = CommandResult(0, "Mail queue is empty\n", "")
QUEUE_TWO = CommandResult(
    0,
    "-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n"
    "082E0140BBF*    349 Sun Oct 11 12:42:51  noreply@example.org\n"
    "                                         a@example.com\n"
    "\n"
    "-- 1 Kbytes in 2 Requests.\n",
    "",
)
UPSTREAM_PASSWORD = "s3cr3t-upstream-pw"


def enable_smtp(stack, **values: str) -> None:
    """The profile on, and the relay configured the way setup stores it."""
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},smtp")
    module = stack["config"] / "infra" / "smtp-relay"
    module.mkdir(parents=True, exist_ok=True)
    settings = {
        smtp.KEY_HOST: "smtp.example.org",
        smtp.KEY_PORT: "587",
        smtp.KEY_SECURITY: "starttls",
        smtp.KEY_USER: "mailer",
        smtp.KEY_FROM: "noreply@example.org",
        **values,
    }
    (module / ".env").write_text(
        "".join(f"{key}={value}\n" for key, value in settings.items()), encoding="utf-8"
    )
    smtp.write_password(stack["config"], UPSTREAM_PASSWORD)


def smtp_docker(queue: CommandResult = QUEUE_EMPTY, *, relay_state: str | None = "running"):
    containers = smtp_relay_container(relay_state) if relay_state else []
    return FakeDocker(healthy_core() + healthy_addon() + containers, tools={"postqueue": queue})


class ProbeSpy:
    def __init__(self, outcome: smtp.ProbeResult):
        self.outcome = outcome
        self.calls: list[tuple] = []

    def __call__(self, *args):
        self.calls.append(args)
        return self.outcome


def test_smtp_is_skipped_before_setup(tmp_path, stack):
    report = doctor.run_checks(
        tmp_path / "never-set-up", stack["repo"], run=healthy_docker(), probes=probes(), now=NOW
    )

    assert result(report, "smtp").status == SKIP
    assert "not set up" in result(report, "smtp").summary


def test_smtp_is_not_configured_while_the_profile_is_off(stack):
    spy = ProbeSpy(smtp.ProbeResult(True, "ok"))
    check = result(run_doctor(stack, smtp_probe=spy), "smtp")

    assert check.status == SKIP
    assert check.summary.startswith("not configured")
    assert spy.calls == [], "nothing is contacted while the relay is off"


def test_smtp_warns_when_the_profile_is_on_but_nothing_is_configured(stack):
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},smtp")
    check = result(run_doctor(stack), "smtp")

    assert check.status == WARN
    assert check.summary.startswith("not configured")
    assert "setup --smtp" in check.summary


def test_smtp_reachable_with_a_running_relay_and_an_empty_queue(stack):
    enable_smtp(stack)
    spy = ProbeSpy(smtp.ProbeResult(True, "ok", login="ok"))

    check = result(run_doctor(stack, docker=smtp_docker(), smtp_probe=spy), "smtp")

    assert check.status == PASS
    assert check.summary == "reachable (starttls, login ok); relay running; queue empty"
    assert spy.calls == [
        ("smtp.example.org", 587, "starttls", "mailer", UPSTREAM_PASSWORD, True)
    ], "the probe logs in with the stored password"
    assert check.details["queued"] == 0


def test_smtp_unreachable_names_the_stage_and_the_reason(stack):
    enable_smtp(stack)
    spy = ProbeSpy(smtp.ProbeResult(False, "connect", "[Errno 111] Connection refused"))

    check = result(run_doctor(stack, docker=smtp_docker(), smtp_probe=spy), "smtp")

    assert check.status == FAIL
    assert check.summary.startswith("unreachable (connect: [Errno 111] Connection refused)")
    assert "relay running" in check.summary


def test_smtp_fails_for_a_login_the_server_refuses(stack):
    enable_smtp(stack)
    spy = ProbeSpy(smtp.ProbeResult(False, "auth", "login refused: (535, b'bad credentials')"))

    check = result(run_doctor(stack, docker=smtp_docker(), smtp_probe=spy), "smtp")

    assert check.status == FAIL
    assert check.summary.startswith("unreachable (auth:")


def test_smtp_warns_about_messages_waiting_in_the_queue(stack):
    enable_smtp(stack)

    check = result(run_doctor(stack, docker=smtp_docker(QUEUE_TWO)), "smtp")

    assert check.status == WARN
    assert "2 message(s) waiting" in check.summary
    assert check.summary.startswith("2 message(s) waiting"), "the problem comes before the notes"
    assert check.details["queued"] == 2


def test_smtp_warns_when_the_relay_was_never_created(stack):
    enable_smtp(stack)

    check = result(run_doctor(stack, docker=smtp_docker(relay_state=None)), "smtp")

    assert check.status == WARN
    assert "not created" in check.summary
    assert "queue" not in check.summary, "no queue to read without a container"


def test_smtp_warns_when_the_relay_is_not_running(stack):
    enable_smtp(stack)
    docker = smtp_docker(relay_state="exited")

    check = result(run_doctor(stack, docker=docker), "smtp")

    assert check.status == WARN
    assert "the relay is exited" in check.summary
    assert not any(c[:2] == ["docker", "exec"] for c in docker.calls)


def test_smtp_does_not_contact_the_upstream_from_inside_a_container(stack):
    # papaia-manager polls doctor from its own container: it must not reach the provider.
    enable_smtp(stack)
    spy = ProbeSpy(smtp.ProbeResult(False, "connect", "must not be called"))

    check = result(
        run_doctor(stack, docker=smtp_docker(), smtp_probe=spy, in_container=lambda: True), "smtp"
    )

    assert spy.calls == []
    assert check.status == PASS
    assert "only probed on the host" in check.summary
    assert "relay running" in check.summary and "queue empty" in check.summary


def test_an_unreachable_mail_server_fails_the_run_other_mail_trouble_does_not(stack):
    # BE-29 no. 9: notices and warning mails stop while the mail server does not answer.
    enable_smtp(stack)
    spy = ProbeSpy(smtp.ProbeResult(False, "resolve", "cannot resolve smtp.example.org"))

    report = run_doctor(stack, docker=smtp_docker(QUEUE_TWO), smtp_probe=spy)

    assert result(report, "smtp").status == FAIL
    assert "unreachable" in result(report, "smtp").summary
    assert report.exit_code == 2

    queued_only = run_doctor(stack, docker=smtp_docker(QUEUE_TWO))
    assert result(queued_only, "smtp").status == WARN
    assert queued_only.exit_code == 0


def test_smtp_report_validates_and_holds_no_secret(stack):
    enable_smtp(stack)
    report = run_doctor(stack, docker=smtp_docker(QUEUE_TWO))

    document = doctor.to_json(report)
    assert not list(VALIDATOR.iter_errors(json.loads(document)))
    assert UPSTREAM_PASSWORD not in document


# ─────────────────────────────────────────────────────────────────────────
# localai_native (ADR 0012)
# ─────────────────────────────────────────────────────────────────────────


def native_localai(stack, tmp_path: Path, *, installed: str | None = "1") -> Path:
    """LocalAI with the native runtime; the stack's pin is `example/image:1`."""
    set_env(
        stack,
        COMPOSE_PROFILES=f"{PROFILES},localai",
        LOCALAI_RUNTIME="native",
        PAPAIA_WORKSPACE_DIR=str(tmp_path / "workspace"),
        LOCALAI_EXT_PORT="8200",
    )
    home = tmp_path / "workspace" / "localai" / "papaia"
    if installed:
        (home / "bin").mkdir(parents=True)
        (home / "bin" / f"local-ai-{installed}").write_bytes(b"binary")
    return home


def native_result(
    stack,
    ready: bool,
    *,
    in_container: bool = False,
    launchd: bool = False,
    docker: FakeDocker | None = None,
) -> doctor.CheckResult:
    asked: list[str] = []

    def localai_ready(url: str) -> bool:
        asked.append(url)
        return ready

    report = run_doctor(
        stack,
        docker=docker,
        localai_ready=localai_ready,
        in_container=lambda: in_container,
        launchd_host=lambda: launchd,
    )
    found = result(report, "localai_native")
    found.details["asked"] = asked
    return found


def test_localai_native_is_skipped_for_the_container_runtime(stack):
    enable_localai(stack)
    assert result(run_doctor(stack), "localai_native").status == SKIP


def test_localai_native_passes_when_the_pinned_binary_answers(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = native_result(stack, ready=True)
    assert found.status == PASS
    assert found.summary == "LocalAI 1 answers on http://127.0.0.1:8200/readyz"
    assert found.details["asked"] == ["http://127.0.0.1:8200/readyz"]


def test_a_native_localai_that_does_not_run_is_a_warning_with_the_log(stack, tmp_path):
    home = native_localai(stack, tmp_path)
    found = native_result(stack, ready=False)
    assert found.status == WARN
    assert "run 'papaia-ctl start'" in found.summary
    assert str(home / "logs" / "localai.log") in found.summary


def test_a_missing_or_outdated_binary_is_a_warning(stack, tmp_path):
    native_localai(stack, tmp_path, installed=None)
    assert "not installed yet" in native_result(stack, ready=False).summary
    (tmp_path / "workspace" / "localai" / "papaia" / "bin").mkdir(parents=True)
    (tmp_path / "workspace" / "localai" / "papaia" / "bin" / "local-ai-0").write_bytes(b"x")
    found = native_result(stack, ready=True)
    assert found.status == WARN
    assert "this release pins 1: run 'papaia-ctl start'" in found.summary


def test_inside_a_container_the_native_localai_is_probed_through_the_host(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = native_result(stack, ready=True, in_container=True)
    assert found.details["asked"] == ["http://host.docker.internal:8200/readyz"]


def test_the_gpu_check_skips_a_native_localai_without_a_variant(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = result(run_doctor(stack, localai_ready=lambda url: True), "gpu")
    assert found.status == SKIP
    assert "variant" not in found.details


# The launchd job on the Mac, from recorded `launchctl print` output.
LAUNCHCTL_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "launchctl"
JOB_RUNNING = CommandResult(
    0, (LAUNCHCTL_FIXTURES / "print-running.txt").read_text(encoding="utf-8"), ""
)
JOB_CRASHED = CommandResult(
    0, (LAUNCHCTL_FIXTURES / "print-crashed.txt").read_text(encoding="utf-8"), ""
)
JOB_NOT_LOADED = CommandResult(
    113,
    "",
    'Bad request.\nCould not find service "de.fidonis.papaia.papaia.localai" in domain for'
    " user gui: 501\n",
)


def launchd_docker(job: CommandResult, *, stack_runs: bool = True) -> FakeDocker:
    ps = healthy_core() + healthy_addon() if stack_runs else []
    return FakeDocker(ps, tools={"launchctl": job})


def test_a_running_launchd_job_that_answers_passes(stack, tmp_path):
    native_localai(stack, tmp_path)
    docker = launchd_docker(JOB_RUNNING)
    found = native_result(stack, ready=True, launchd=True, docker=docker)
    assert found.status == PASS
    assert "de.fidonis.papaia.papaia.localai" in found.summary
    assert found.details["launchd"] == {
        "label": "de.fidonis.papaia.papaia.localai",
        "loaded": True,
        "state": "running",
        "pid": 70027,
        "last_exit": "(never exited)",
    }
    printed = [c for c in docker.calls if c[0] == "launchctl"]
    target = f"gui/{os.getuid()}/de.fidonis.papaia.papaia.localai"
    assert printed == [["launchctl", "print", target]]


@pytest.mark.parametrize("job", [JOB_RUNNING, JOB_CRASHED])
def test_a_loaded_job_without_an_answer_is_a_warning(stack, tmp_path, job):
    home = native_localai(stack, tmp_path)
    found = native_result(stack, ready=False, launchd=True, docker=launchd_docker(job))
    assert found.status == WARN
    assert "is loaded" in found.summary and "does not answer" in found.summary
    assert str(home / "logs" / "localai.log") in found.summary


def test_a_job_that_is_not_loaded_while_the_stack_runs_is_a_warning(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = native_result(stack, ready=False, launchd=True, docker=launchd_docker(JOB_NOT_LOADED))
    assert found.status == WARN
    assert "not loaded although the stack runs" in found.summary
    assert found.details["launchd"]["loaded"] is False


def test_a_localai_started_by_hand_is_a_warning_too(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = native_result(stack, ready=True, launchd=True, docker=launchd_docker(JOB_NOT_LOADED))
    assert found.status == WARN
    assert "not through launchd" in found.summary


def test_a_job_that_is_not_loaded_with_the_stack_stopped_is_skipped(stack, tmp_path):
    native_localai(stack, tmp_path)
    docker = launchd_docker(JOB_NOT_LOADED, stack_runs=False)
    found = native_result(stack, ready=False, launchd=True, docker=docker)
    assert found.status == SKIP
    assert "stack is stopped" in found.summary


def test_a_localai_that_answers_without_its_job_while_the_stack_is_stopped_is_a_warning(
    stack, tmp_path
):
    native_localai(stack, tmp_path)
    docker = launchd_docker(JOB_NOT_LOADED, stack_runs=False)
    found = native_result(stack, ready=True, launchd=True, docker=docker)
    assert found.status == WARN
    assert "the stack is stopped, but LocalAI answers" in found.summary
    assert "and LocalAI with it" not in found.summary


def test_without_launchctl_the_probe_alone_decides(stack, tmp_path):
    native_localai(stack, tmp_path)
    found = native_result(stack, ready=True, launchd=True, docker=launchd_docker(
        CommandResult(127, "", "launchctl: command not found")))  # fmt: skip
    assert found.status == PASS
    assert "launchd" not in found.details


def test_in_a_container_launchctl_is_not_asked(stack, tmp_path):
    native_localai(stack, tmp_path)
    docker = launchd_docker(JOB_RUNNING)
    found = native_result(stack, ready=False, in_container=True, launchd=True, docker=docker)
    assert found.status == WARN
    assert "on the Mac" in found.summary
    assert not [c for c in docker.calls if c[0] == "launchctl"]


def test_the_doctor_json_with_a_launchd_job_matches_the_schema(stack, tmp_path):
    native_localai(stack, tmp_path)
    report = run_doctor(
        stack,
        docker=launchd_docker(JOB_RUNNING),
        localai_ready=lambda url: True,
        launchd_host=lambda: True,
    )
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))


# ─────────────────────────────────────────────────────────────────────────
# lifecycle
# ─────────────────────────────────────────────────────────────────────────

LIFECYCLE_OK = {
    "status": "ok",
    "revocations_age_seconds": 3,
    "last_poll_age_seconds": 4,
    "last_reconcile_age_seconds": 1200,
    "disabled_with_consent": 0,
    "gap_revoke_age_seconds": None,
    "parked_revocations": 0,
    "skipped_revocations": 0,
    "seq": 812,
}


def lifecycle_docker(
    report: dict | str | None = None, *, state: str | None = "running", code: int = 0
) -> FakeDocker:
    """A stack with papaia-lifecycle whose `lifecycle.py health` prints `report`."""
    body = LIFECYCLE_OK if report is None else report
    text = body if isinstance(body, str) else json.dumps(body)
    containers = lifecycle_container(state) if state else []
    return FakeDocker(
        healthy_core() + healthy_addon() + containers,
        tools={"python3": CommandResult(code, text + "\n", "")},
    )


def lifecycle_result(stack, docker: FakeDocker) -> doctor.CheckResult:
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},lifecycle")
    return result(run_doctor(stack, docker=docker), "lifecycle")


def test_lifecycle_is_skipped_before_setup(tmp_path, stack):
    report = doctor.run_checks(
        tmp_path / "never-set-up", stack["repo"], run=healthy_docker(), probes=probes(), now=NOW
    )
    assert result(report, "lifecycle").status == SKIP


def test_lifecycle_is_skipped_while_the_profile_is_off(stack):
    found = result(run_doctor(stack, docker=lifecycle_docker()), "lifecycle")
    assert found.status == SKIP
    assert "profile" in found.summary


def test_lifecycle_passes_with_a_recent_reconciliation(stack):
    docker = lifecycle_docker()
    found = lifecycle_result(stack, docker)
    assert found.status == PASS, found.summary
    assert "20 min ago" in found.summary
    assert found.details["last_reconcile_age_seconds"] == 1200
    execs = [c for c in docker.calls if c[:2] == ["docker", "exec"]]
    assert execs == [
        [
            "docker",
            "exec",
            "papaia-papaia-lifecycle-1",
            "python3",
            "-I",
            "/opt/papaia-lifecycle/lifecycle.py",
            "health",
            "--key-dir=/var/lib/papaia-lifecycle",
            "--state-dir=/var/lib/papaia-security-state",
            "--journal-dir=/var/lib/papaia-backup/erasure-journal",
            "--journal-local-dir=/var/lib/papaia-lifecycle/erasure-journal",
        ]
    ]


def test_lifecycle_fails_when_the_last_reconciliation_is_older_than_two_hours(stack):
    report = dict(LIFECYCLE_OK, last_reconcile_age_seconds=2 * 3600 + 1, status="fail")
    found = lifecycle_result(stack, lifecycle_docker(report, code=1))
    assert found.status == FAIL
    assert "reconciliation" in found.summary


def test_lifecycle_fails_without_any_reconciliation(stack):
    report = dict(LIFECYCLE_OK, last_reconcile_age_seconds=None)
    assert lifecycle_result(stack, lifecycle_docker(report)).status == FAIL


def test_lifecycle_fails_while_a_deactivated_account_holds_a_consent(stack):
    report = dict(LIFECYCLE_OK, disabled_with_consent=2, status="fail")
    found = lifecycle_result(stack, lifecycle_docker(report, code=1))
    assert found.status == FAIL
    assert "2 deactivated account(s)" in found.summary


def test_lifecycle_warns_after_a_gap_revoke(stack):
    report = dict(LIFECYCLE_OK, gap_revoke_age_seconds=3600)
    found = lifecycle_result(stack, lifecycle_docker(report))
    assert found.status == WARN
    assert "lifecycle_gap_revoke" in found.summary


def test_lifecycle_no_longer_warns_a_week_after_a_gap_revoke(stack):
    report = dict(LIFECYCLE_OK, gap_revoke_age_seconds=8 * 24 * 3600)
    assert lifecycle_result(stack, lifecycle_docker(report)).status == PASS


@pytest.mark.parametrize("field", ["parked_revocations", "skipped_revocations"])
def test_lifecycle_warns_about_accounts_it_could_not_revoke(stack, field):
    report = dict(LIFECYCLE_OK, **{field: 1})
    assert lifecycle_result(stack, lifecycle_docker(report)).status == WARN


@pytest.mark.parametrize(
    "fields", [{"journal_pending": 2}, {"journal_target": "unreachable", "journal_pending": 1}]
)
def test_lifecycle_warns_while_the_erasure_journal_is_not_at_the_target(stack, fields):
    report = {**LIFECYCLE_OK, "status": "warn", "journal_target": "ok", "journal_pending": 0}
    report.update(fields)
    found = lifecycle_result(stack, lifecycle_docker(report, code=1))
    assert found.status == WARN
    assert "erasure journal" in found.summary


def test_lifecycle_fails_for_an_old_revocation_list(stack):
    report = dict(LIFECYCLE_OK, revocations_age_seconds=400, status="fail")
    assert lifecycle_result(stack, lifecycle_docker(report, code=1)).status == FAIL


def test_lifecycle_fails_when_the_service_does_not_run(stack):
    found = lifecycle_result(stack, lifecycle_docker(state="exited"))
    assert found.status == FAIL
    assert "exited" in found.summary


def test_lifecycle_fails_when_the_health_report_cannot_be_read(stack):
    found = lifecycle_result(stack, lifecycle_docker("Traceback (most recent call last):"))
    assert found.status == FAIL


@pytest.mark.parametrize(
    "report",
    [
        dict(LIFECYCLE_OK, last_reconcile_age_seconds="soon"),
        dict(LIFECYCLE_OK, disabled_with_consent=True),
        dict(LIFECYCLE_OK, journal_target="somewhere"),
        dict(LIFECYCLE_OK, journal_pending=-1),
        ["not", "an", "object"],
    ],
)
def test_lifecycle_refuses_a_malformed_health_report(stack, report):
    assert lifecycle_result(stack, lifecycle_docker(report)).status == FAIL


def test_lifecycle_is_skipped_where_the_service_is_not_declared(stack):
    found = lifecycle_result(stack, lifecycle_docker(state=None))
    assert found.status == SKIP


def test_cli_doctor_lifecycle_runs_only_that_check(stack, monkeypatch, capsys):
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},lifecycle")
    code = _run_cli(stack, monkeypatch, lifecycle_docker(), "lifecycle", "--json")
    document = json.loads(capsys.readouterr().out)
    assert code == 0
    assert [c["name"] for c in document["checks"]] == ["lifecycle"]
    assert document["checks"][0]["status"] == PASS
    assert not list(VALIDATOR.iter_errors(document))


def test_cli_doctor_lifecycle_exits_2_on_fail(stack, monkeypatch, capsys):
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},lifecycle")
    report = dict(LIFECYCLE_OK, disabled_with_consent=1, status="fail")
    code = _run_cli(stack, monkeypatch, lifecycle_docker(report, code=1), "lifecycle")
    assert code == 2
    assert "lifecycle" in capsys.readouterr().out


# ─────────────────────────────────────────────────────────────────────────
# identity (federation, docs/federation.md)
# ─────────────────────────────────────────────────────────────────────────

FEDERATED_OK = dict(LIFECYCLE_OK, status_sync_age_seconds=20, status_sync_failing_seconds=0)


def federate(stack) -> None:
    for name, doc in (
        (
            "idp.yaml",
            {
                "format": "papaia.idp/1",
                "issuer": "https://login.firma.example/realms/firma",
                "authorization_url": "https://login.firma.example/auth",
                "token_url": "https://login.firma.example/token",
                "jwks_url": "https://login.firma.example/certs",
                "client_id": "papaia-broker",
                "acr_values": ["1"],
                "contact": "IT-Service",
                "status_sync": {
                    "kind": "keycloak",
                    "url": "https://login.firma.example",
                    "realm": "firma",
                    "client_id": "papaia-status-sync",
                },
            },
        ),
        (
            "idp-group-map.yaml",
            {"format": "papaia.idp-group-map/1", "groups": []},
        ),
    ):
        path = stack["config"] / "security" / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        path.chmod(0o600)


def identity_result(stack, docker: FakeDocker, *, profile: bool = True) -> doctor.CheckResult:
    federate(stack)
    if profile:
        set_env(stack, COMPOSE_PROFILES=f"{PROFILES},lifecycle")
    return result(run_doctor(stack, docker=docker), "identity")


def test_identity_is_skipped_without_federation(stack):
    found = result(run_doctor(stack, docker=lifecycle_docker()), "identity")
    assert found.status == SKIP
    assert "idp.yaml" in found.summary


def test_identity_passes_with_a_recent_status_sync(stack):
    found = identity_result(stack, lifecycle_docker(FEDERATED_OK))
    assert found.status == PASS, found.summary
    assert found.details["status_sync_age_seconds"] == 20


def test_identity_fails_when_the_status_sync_fails_for_longer_than_300_seconds(stack):
    report = dict(FEDERATED_OK, status="fail", status_sync_failing_seconds=301,
                  status_sync_age_seconds=361)
    found = identity_result(stack, lifecycle_docker(report, code=1))
    assert found.status == FAIL
    assert "federation disturbed" in found.summary


def test_identity_fails_without_a_successful_round_in_300_seconds(stack):
    report = dict(FEDERATED_OK, status_sync_age_seconds=301)
    assert identity_result(stack, lifecycle_docker(report)).status == FAIL


def test_identity_fails_when_the_status_sync_never_ran(stack):
    found = identity_result(stack, lifecycle_docker(LIFECYCLE_OK))
    assert found.status == FAIL
    assert "has not run" in found.summary


def test_identity_fails_without_the_lifecycle_profile(stack):
    found = identity_result(stack, lifecycle_docker(FEDERATED_OK), profile=False)
    assert found.status == FAIL
    assert "lifecycle profile" in found.summary


def test_identity_fails_when_the_service_does_not_run(stack):
    assert identity_result(stack, lifecycle_docker(state="exited")).status == FAIL


def test_identity_fails_for_an_unusable_idp_yaml(stack):
    federate(stack)
    (stack["config"] / "security" / "idp.yaml").write_text("format: nope\n", encoding="utf-8")
    found = result(run_doctor(stack, docker=lifecycle_docker(FEDERATED_OK)), "identity")
    assert found.status == FAIL
    assert "not usable" in found.summary


@pytest.mark.parametrize("value", ["soon", -1, True])
def test_identity_refuses_a_malformed_health_report(stack, value):
    report = dict(FEDERATED_OK, status_sync_failing_seconds=value)
    assert identity_result(stack, lifecycle_docker(report)).status == FAIL


def test_cli_doctor_with_an_unknown_check_name_exits_2(stack, monkeypatch, capsys):
    code = _run_cli(stack, monkeypatch, healthy_docker(), "nope")
    assert code == 2
    assert "nope" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────
# siem
# ─────────────────────────────────────────────────────────────────────────

SIEM_TARGET = "syslog-tls://siem.example.org:6514"


def siem_report(*targets: dict, verify: dict | None = None,
                verify_age: int | None = 600) -> dict:
    return {
        "targets": list(targets),
        "metrics": {
            "papaia_audit_export_lag_seconds": {t["target"]: t["lag_seconds"] for t in targets},
            "papaia_audit_export_backlog": {t["target"]: t["backlog"] for t in targets},
            "papaia_audit_oldest_event_age_days": 12,
            "papaia_audit_verify_ok": verify if verify is not None else {"papaia-flow": 1},
            "papaia_audit_verify_age_seconds": verify_age,
        },
    }


def siem_target(status: str = "ok", *, active: bool = True, lag: int = 0, backlog: int = 0,
                failing: int = 0, text: str = "") -> dict:
    return {"target": SIEM_TARGET, "active": active, "status": status, "text": text,
            "backlog": backlog, "lag_seconds": lag, "failing_seconds": failing}


def df_text(percent: int) -> str:
    return (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        f"/dev/vda1 10000000 {percent * 100000} {(100 - percent) * 100000} {percent}% "
        "/var/lib/postgresql/data\n"
    )


def audit_containers() -> list[str]:
    return [
        ps_line("papaia-papaia-audit-1", "running", "Up 2 hours (healthy)", "papaia-audit",
                "papaia-audit", "audit"),
        ps_line("papaia-papaia-audit-db-1", "running", "Up 2 hours (healthy)", "papaia-audit-db",
                "papaia-audit", "database"),
    ]


def siem_docker(report: dict | str, percent: int = 40, *, code: int = 0) -> FakeDocker:
    text = report if isinstance(report, str) else json.dumps(report)
    return FakeDocker(
        healthy_core() + healthy_addon() + audit_containers(),
        tools={"python3": CommandResult(code, text + "\n", ""),
               "df": CommandResult(0, df_text(percent), "")},
    )


def siem_result(stack, docker: FakeDocker, **env: str) -> doctor.CheckResult:
    set_env(stack, COMPOSE_PROFILES=f"{PROFILES},audit", **env)
    return result(run_doctor(stack, docker=docker), "siem")


def test_siem_is_skipped_while_the_audit_profile_is_off(stack):
    assert result(run_doctor(stack, docker=siem_docker(siem_report())), "siem").status == SKIP


def test_siem_warns_without_a_target(stack):
    found = siem_result(stack, siem_docker(siem_report()))
    assert found.status == WARN
    assert "no SIEM target" in found.summary


def test_siem_passes_while_the_target_takes_the_events(stack):
    docker = siem_docker(siem_report(siem_target()))
    found = siem_result(stack, docker, PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == PASS, found.summary
    assert found.details["disk_percent"] == 40
    assert found.details["metrics"]["papaia_audit_oldest_event_age_days"] == 12
    execs = [c for c in docker.calls if c[:2] == ["docker", "exec"]]
    assert ["docker", "exec", "papaia-papaia-audit-1", "python3", "-I", "-m", "papaia_audit",
            "siem-status"] in execs
    assert ["docker", "exec", "papaia-papaia-audit-db-1", "df", "-P",
            "/var/lib/postgresql/data"] in execs


def test_siem_fails_when_the_target_has_not_taken_events_for_more_than_10_minutes(stack):
    target = siem_target("fail", lag=660, backlog=40, failing=660,
                         text="takes no events for 11 min")
    found = siem_result(stack, siem_docker(siem_report(target)),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == FAIL
    assert SIEM_TARGET in found.summary and "11 min" in found.summary


def test_siem_names_an_inactive_target_that_holds_events_back(stack):
    old = dict(siem_target("warn", active=False, backlog=9, lag=4000,
                           text="no longer configured, holds back 9 event(s)"),
               target="https://old.example.org:443/in")
    found = siem_result(stack, siem_docker(siem_report(siem_target(), old)),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == WARN
    assert "https://old.example.org:443/in" in found.summary


@pytest.mark.parametrize("percent, expected", [(79, PASS), (80, WARN), (95, FAIL)])
def test_siem_judges_the_volume_of_the_audit_database(stack, percent, expected):
    found = siem_result(stack, siem_docker(siem_report(siem_target()), percent),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == expected
    if expected != PASS:
        assert f"{percent} %" in found.summary


def test_siem_fails_when_a_chain_does_not_verify(stack):
    report = siem_report(siem_target(), verify={"papaia-flow": 0, "papaia-studio": 1})
    found = siem_result(stack, siem_docker(report),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == FAIL
    assert "papaia-flow" in found.summary


@pytest.mark.parametrize("age", [None, 2 * 3600 + 1])
def test_siem_warns_while_the_hourly_verification_is_missing_or_old(stack, age):
    found = siem_result(stack, siem_docker(siem_report(siem_target(), verify_age=age)),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == WARN
    assert "verification" in found.summary and "papaia-ctl audit verify" in found.summary


def test_siem_warns_when_the_operations_address_has_no_mail_relay(stack):
    found = siem_result(stack, siem_docker(siem_report(siem_target())),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org",
                        PAPAIA_OPERATIONS_MAIL="ops@example.org")
    assert found.status == WARN
    assert "PAPAIA_OPERATIONS_MAIL" in found.summary and "smtp" in found.summary


def test_siem_fails_and_names_a_source_refused_for_a_taken_number(stack):
    refused = [{"source": "papaia-connect", "source_seq": 1, "age_seconds": 40}]
    report = dict(siem_report(siem_target()), refused_sources=refused)

    found = siem_result(stack, siem_docker(report),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")

    assert found.status == FAIL
    assert "refuses the rows of papaia-connect: source_seq 1" in found.summary
    assert "papaia-ctl audit continue --source=papaia-connect --at=1" in found.summary
    assert found.details["refused_sources"] == refused


@pytest.mark.parametrize("last, expected, number, texts", [
    (2, 3, 9, ("the last stored source_seq is 2, the refused one 9; 6 rows are missing "
               "(source_seq 3 to 8)",)),
    (2, 3, 4, ("the last stored source_seq is 2, the refused one 4; 1 row is missing "
               "(source_seq 3)",)),
    (0, 1, 5, ("none is stored, the refused one 5; 4 rows are missing (source_seq 1 to 4)",)),
])
def test_siem_fails_and_names_what_is_missing_of_a_source_refused_for_a_gap(
        stack, last, expected, number, texts):
    refused = [{"source": "papaia-connect", "source_seq": number, "age_seconds": 40,
                "expected_source_seq": expected, "last_source_seq": last}]
    report = dict(siem_report(siem_target()), refused_sources=refused)

    found = siem_result(stack, siem_docker(report),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")

    assert found.status == FAIL
    assert "refuses the rows of papaia-connect for a gap" in found.summary
    for text in (*texts, "A restored older backup can cause this",
                 f"papaia-ctl audit continue --source=papaia-connect --at={number} "):
        assert text in found.summary
    # The switch is asked for by the command itself, once it has named the range.
    assert "--accept-gap" not in found.summary and "is taken" not in found.summary


@pytest.mark.parametrize("value", [
    "papaia-connect",
    [{"source": "papaia-connect"}],
    [{"source": "papaia-connect", "source_seq": 9, "age_seconds": 1, "expected_source_seq": 9,
      "last_source_seq": 8}],
    [{"source": "papaia-connect", "source_seq": 9, "age_seconds": 1, "expected_source_seq": 3}],
])
def test_siem_does_not_pass_on_a_malformed_list_of_refused_sources(stack, value):
    report = dict(siem_report(siem_target()), refused_sources=value)

    found = siem_result(stack, siem_docker(report),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")

    assert found.status == FAIL and "cannot be read" in found.summary


def _audit_source(stack, monkeypatch, *, age: int = 3 * 3600, state: str = "running") -> None:
    """The add-on of the stack is the audit source mcp-paperless, with a certificate issued
    `age` seconds before the check."""
    source = "mcp-paperless"
    monkeypatch.setattr(doctor.cli_addon, "addon_source_owners",
                        lambda *_: {source: "paperless", "papaia-flow": "flow"})
    path = stack["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    for entry in deployed["addons"]:
        entry["state"] = state
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")
    base = stack["config"] / "infra" / "audit"
    folder = base / "clients" / source
    folder.mkdir(parents=True)
    issued = NOW.timestamp() - age
    os.utime(folder, (issued, issued))
    (base / "service").mkdir(exist_ok=True)
    (base / "service" / "sources.json").write_text(json.dumps(
        {"format": "papaia.audit-sources/1", "sources": {source: ["sha256:00"]}}))


def _siem_with(stack, report: dict) -> doctor.CheckResult:
    return siem_result(stack, siem_docker(report),
                       PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")


def test_siem_warns_about_an_add_on_that_never_stored_an_event(stack, monkeypatch):
    """Its rows wait in its own database, which nothing here reads (#1137)."""
    _audit_source(stack, monkeypatch)
    found = _siem_with(stack, siem_report(siem_target()))
    assert found.status == WARN
    assert "mcp-paperless (add-on paperless)" in found.summary
    assert "papaia-flow" not in found.summary  # it has a chain
    assert found.details["never_delivered"] == ["mcp-paperless"]


@pytest.mark.parametrize("case", ["delivered", "new", "stopped", "refused", "unverified"])
def test_siem_does_not_judge_a_source_it_cannot_or_need_not(stack, monkeypatch, case):
    _audit_source(stack, monkeypatch, age=60 if case == "new" else 3 * 3600,
                  state="stopped" if case == "stopped" else "running")
    report = siem_report(
        siem_target(), verify={"mcp-paperless": 1} if case == "delivered" else None,
        verify_age=None if case == "unverified" else 600)
    if case == "refused":
        report["refused_sources"] = [
            {"source": "mcp-paperless", "source_seq": 1, "age_seconds": 40}]
    found = _siem_with(stack, report)
    assert "never_delivered" not in found.details
    assert found.status == {"refused": FAIL, "unverified": WARN}.get(case, PASS), found.summary


def test_siem_fails_when_its_report_cannot_be_read(stack):
    found = siem_result(stack, siem_docker("not json", code=1),
                        PAPAIA_AUDIT_SIEM_TARGET="syslog-tls://siem.example.org")
    assert found.status == FAIL


# ─────────────────────────────────────────────────────────────────────────
# person_export: archives of information requests (14 days at most)
# ─────────────────────────────────────────────────────────────────────────

_REQUEST = "5414c612-b79d-4c6c-b2f2-ededf8aee356"


def _person_archive(stack, written: datetime) -> Path:
    from lib import person_request

    folder = person_request.archive_dir(stack["config"], create=True)
    (folder / f"{_REQUEST}{person_request.ARCHIVE_SUFFIX}").write_bytes(b"age")
    person_request.record_archive(stack["config"], _REQUEST, written)
    return folder


def test_person_export_warns_while_an_archive_waits_and_fails_after_14_days(stack):
    _person_archive(stack, NOW - timedelta(days=3))
    waiting = result(run_doctor(stack), "person_export")
    assert waiting.status == WARN
    assert waiting.details["archives"] == [{"request": _REQUEST, "age_days": 3}]
    assert "handover" in waiting.summary

    overdue = doctor.run_checks(stack["config"], stack["repo"], run=healthy_docker(),
                                probes=probes(), now=NOW + timedelta(days=12))
    check = result(overdue, "person_export")
    assert check.status == FAIL
    assert "papaia-ctl person sweep" in check.summary


def test_person_export_fails_for_a_folder_others_can_open(stack):
    folder = _person_archive(stack, NOW)
    folder.chmod(0o755)
    check = result(run_doctor(stack), "person_export")
    assert check.status == FAIL
    assert "0700" in check.summary


# A job left loaded after LocalAI was switched off or back to its container where launchd
# was out of reach (papaia-manager's container).
LEFTOVER = "of the native LocalAI is still loaded although"


def leftover_result(stack, job: CommandResult, *, in_container=False, launchd=True):
    docker = launchd_docker(job)
    report = run_doctor(
        stack,
        docker=docker,
        in_container=lambda: in_container,
        launchd_host=lambda: launchd,
    )
    return result(report, "localai_native"), [c for c in docker.calls if c[0] == "launchctl"]


@pytest.mark.parametrize("job", [JOB_RUNNING, JOB_CRASHED])
def test_a_job_still_loaded_for_the_container_runtime_is_a_warning(stack, job):
    enable_localai(stack)
    set_env(stack, LOCALAI_RUNTIME="container", LOCALAI_EXT_PORT="8200")
    found, _ = leftover_result(stack, job)
    assert found.status == WARN
    assert f"de.fidonis.papaia.papaia.localai {LEFTOVER} LocalAI runs in its container" in (
        found.summary
    )
    assert "port 8200" in found.summary and "'papaia-ctl stop'" in found.summary
    assert found.details["launchd"]["loaded"] is True


def test_a_job_still_loaded_while_localai_is_off_is_a_warning(stack, tmp_path):
    # Switched off with the runtime still stored as native.
    native_localai(stack, tmp_path)
    set_env(stack, COMPOSE_PROFILES=PROFILES)
    found, _ = leftover_result(stack, JOB_RUNNING)
    assert found.status == WARN
    assert f"{LEFTOVER} LocalAI is not enabled" in found.summary


def test_no_loaded_job_while_localai_is_off_or_in_its_container_stays_skipped(stack, tmp_path):
    found, printed = leftover_result(stack, JOB_NOT_LOADED)
    assert (found.status, found.summary) == (SKIP, "LocalAI runs in its container")
    assert printed, "on the Mac the job is looked up"
    native_localai(stack, tmp_path)
    set_env(stack, COMPOSE_PROFILES=PROFILES)
    found, _ = leftover_result(stack, JOB_NOT_LOADED)
    assert (found.status, found.summary) == (SKIP, "LocalAI is not enabled")


@pytest.mark.parametrize("where", [{"in_container": True}, {"launchd": False}])
def test_off_the_mac_a_leftover_job_is_not_looked_up(stack, where):
    enable_localai(stack)
    found, printed = leftover_result(stack, JOB_RUNNING, **where)
    assert (found.status, found.summary) == (SKIP, "LocalAI runs in its container")
    assert printed == []


def test_the_doctor_json_with_a_leftover_job_matches_the_schema(stack):
    enable_localai(stack)
    report = run_doctor(stack, docker=launchd_docker(JOB_RUNNING), launchd_host=lambda: True)
    assert result(report, "localai_native").status == WARN
    assert not list(VALIDATOR.iter_errors(json.loads(doctor.to_json(report))))


# The chat and the services that read the identity provider at its edge name reach the edge
# through host-gateway (lib/edge_reach.py): an edge on 127.0.0.1 is not reachable that way
# from a container on Docker Engine for Linux.


def _edge_on_loopback(stack, monkeypatch, *, platform="linux", **extra):
    set_env(
        stack,
        REVERSE_PROXY_PROVIDER="internal_nginx",
        AUTH_PROVIDER="internal_keycloak",
        OIDC_ISSUER="https://auth.itest.papaia.localhost:52143/realms/papaia",
        COMPOSE_PROFILES="keycloak,librechat",
        KEYCLOAK_EXT_PORT="8110",
        HOST_IP="127.0.0.1",
        **extra,
    )
    monkeypatch.setattr(sys, "platform", platform)


def _with_engine(docker, operating_system):
    def run(cmd, timeout):
        if cmd[:2] == ["docker", "info"]:
            return CommandResult(0, operating_system + "\n", "")
        return docker(cmd, timeout)

    return run


def test_an_edge_on_loopback_is_named_on_docker_engine_for_linux(stack, monkeypatch):
    _edge_on_loopback(stack, monkeypatch)
    docker = _with_engine(healthy_docker(), "Ubuntu 24.04.1 LTS")
    check = result(run_doctor(stack, docker, connect=lambda host, port: False), "ports")

    assert check.status == WARN
    assert "127.0.0.1" in check.summary and "--host-ip" in check.summary
    assert check.details["edge_reach"] == check.summary


@pytest.mark.parametrize(
    "case",
    [
        {"operating_system": "Docker Desktop"},
        {"operating_system": "Ubuntu 24.04.1 LTS", "platform": "darwin"},
        {"operating_system": "Ubuntu 24.04.1 LTS", "HOST_IP": "0.0.0.0"},
        {"operating_system": "Ubuntu 24.04.1 LTS", "REVERSE_PROXY_PROVIDER": "no_proxy"},
    ],
)
def test_an_edge_the_services_reach_is_not_named(stack, monkeypatch, case):
    case = dict(case)
    operating_system = case.pop("operating_system")
    platform = case.pop("platform", "linux")
    _edge_on_loopback(stack, monkeypatch, platform=platform)
    set_env(stack, **case)  # later lines of the file win
    docker = _with_engine(healthy_docker(), operating_system)
    check = result(run_doctor(stack, docker, connect=lambda host, port: False), "ports")

    assert check.status == PASS
    assert "edge_reach" not in check.details


def test_pairings_of_the_suite_that_are_not_recorded_warn(stack, monkeypatch):
    from lib import pairing_approval

    pairing = {"client": "papaia-studio-gateway", "audience": "mcp-paperless", "effects": ["r"]}
    monkeypatch.setattr(pairing_approval, "_trusted_bom",
                        lambda root, anchor=None: {"suite": "1.17.0", "pairings": [pairing]})
    found = result(run_doctor(stack), "pairings")
    assert found.status == WARN
    assert "1 pairing(s) of suite 1.17.0 are not recorded" in found.summary
    assert found.details["not_recorded"] == ["papaia-studio-gateway -> mcp-paperless (r)"]
    # An external provider takes its token exchanges from the recorded list, too.
    set_env(stack, AUTH_PROVIDER="external_oidc")
    assert result(run_doctor(stack), "pairings").status == WARN

    monkeypatch.setattr(pairing_approval, "_trusted_bom",
                        lambda root, anchor=None: {"suite": "1.17.0", "pairings": []})
    assert result(run_doctor(stack), "pairings").status == PASS

    def unreadable(root, anchor=None):
        raise pairing_approval.PairingError("signature does not verify")

    monkeypatch.setattr(pairing_approval, "_trusted_bom", unreadable)
    assert result(run_doctor(stack), "pairings").status == WARN

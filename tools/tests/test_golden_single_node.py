"""Golden tests: what a single-node installation produces, pinned byte for byte.

The multi-node work (topology, node bundles, the link gateway, per-node backup and
upgrade) adds code paths next to the single-node ones. An existing installation must not
notice any of it: the same `setup` writes the same files, `deployment.yaml` keeps its
shape, `status --json` and `doctor --json` read the same and a backup manifest lists the
same artifacts. These tests pin that output for a few fixture deployments, so a change
that leaks into the single-node path fails here instead of on a customer host.

Each fixture runs `setup` against a copy of this checkout's `src/` in a temporary
directory. What legitimately differs between two runs or two machines is normalised
before the digest is taken: generated secrets, the temporary paths, the IDs of the user
running the test and timestamps. Everything else is compared exactly.

When a change to the single-node output is intended, regenerate the snapshot and review
the diff of `golden/single-node.json` like any other change:

    PAPAIA_UPDATE_GOLDEN=1 pytest tests/test_golden_single_node.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from install_helpers import Installation, run_cli
from stack_helpers import FakeDocker, ps_line

from lib import (
    backup,
    common,
    defaults,
    deployment,
    doctor,
    envtree,
    module_health,
    realm_sync,
    smtp,
    status,
)
from lib.doctor import MemInfo, Probes
from lib.external_realm_access import Findings
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).parent / "golden" / "single-node.json"
UPDATE = os.environ.get("PAPAIA_UPDATE_GOLDEN") == "1"
# Set in CI: there the compose comparison must not be skipped for a missing Docker or
# another Compose release.
REQUIRE_COMPOSE = os.environ.get("PAPAIA_REQUIRE_GOLDEN_COMPOSE") == "1"

NOW = datetime(2026, 10, 1, 12, 0, 0, tzinfo=timezone.utc)
GIB = 1024**3

# One deployment per shape an operator commonly picks. The flags are the ones the bash
# wizard hands to `lib.cli setup` after it has asked its questions.
FIXTURES: dict[str, list[str]] = {
    "default": ["--app-host=https://papaia.example.org"],
    "full": [
        "--app-host=https://papaia.example.org",
        # The derived auth host: `setup` re-derives it on a run without flags.
        "--auth-host=https://auth.papaia.example.org",
        "--librechat-host=https://chat.example.org",
        "--litellm-host=https://llm.example.org",
        "--npm-admin-host=https://npm.example.org",
        "--enable-web-search=true",
        "--enable-local-ai=true",
        "--localai-variant=cpu",
        "--localai-host=https://localai.example.org",
        "--enable-manager=true",
        "--manager-host=https://manager.example.org",
        "--enable-rag=true",
        "--qdrant-host=https://qdrant.example.org",
        "--enable-voice=true",
        "--voice-variant=cpu",
        "--enable-smtp=true",
        "--smtp-host=smtp.example.org",
        "--smtp-port=587",
        "--smtp-security=starttls",
        "--smtp-no-auth",
        "--smtp-from=noreply@example.org",
        "--smtp-from-name=papAIa",
        # The one fixture on LiteLLM; the others are new installations on agentgateway.
        "--model-gateway=litellm",
    ],
    # The default install with the connection registry on; `default` is the same install
    # with it off (ADR 0021). Mein Bereich is on in both: it is a mandatory component.
    "connect": [
        "--app-host=https://papaia.example.org",
        "--enable-connect=true",
    ],
    "external-oidc": [
        "--app-host=https://papaia.example.org",
        "--auth-provider=external_oidc",
        "--oidc-issuer=https://login.example.org/realms/corp",
        "--reverse-proxy-provider=external_proxy",
        "--enable-local-ai=false",
        "--enable-manager=false",
    ],
}

# ─────────────────────────────────────────────────────────────────────────
# building an installation
# ─────────────────────────────────────────────────────────────────────────


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_PRIVATE_KEY = re.compile(
    r"(-----BEGIN ([A-Z ]*)PRIVATE KEY-----\n)[A-Za-z0-9+/=\n]+(-----END \2PRIVATE KEY-----)"
)


def _tree_digests(inst: Installation) -> dict[str, str]:
    """sha256 of every file under the config directory, normalised."""
    digests: dict[str, str] = {}
    host_account = realm_sync._host_account()
    for path in sorted(p for p in inst.config.rglob("*") if p.is_file()):
        rel = path.relative_to(inst.config).as_posix()
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            digests[rel] = hashlib.sha256(raw).hexdigest()
            continue
        if rel == "deployed.lock":
            summary = json.loads(text)
            summary["deployed_at"] = "<TIME>"
            text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if rel in ("platform/services.json", "platform/groups.json",
                   "ai/litellm/model-routes.json"):
            doc = json.loads(text)
            doc["generated_at"] = "<TIME>"
            text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if rel == "ai/model-guard/model-keys.json":
            # Listed by the digest of the key, which differs on every run.
            doc = json.loads(inst.normalise(text))
            doc["generated_at"] = "<TIME>"
            doc["keys"] = sorted(doc["keys"].values(), key=lambda e: json.dumps(e, sort_keys=True))
            text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        if rel == "overrides/agentgateway.compose.yml":
            # The digest of the route file, which carries the time it was written.
            text = re.sub(r"(org\.papaia\.config-hash: )[0-9a-f]{64}", r"\1<DIGEST>", text)
            # The upkeep runs as the owner of the configuration: the account of this run.
            owner = inst.config.stat()
            text, found = re.subn(rf"(\buser: )'?{owner.st_uid}:{owner.st_gid}'?$", r"\1<OWNER>",
                                  text, flags=re.MULTILINE)
            assert found == 1, "the user of the database upkeep"
        if rel == "ai/agentgateway/config/config.yaml":
            # Made from the content of the file and a key of this installation.
            text, found = re.subn(r"(keyHash: sha256:)[0-9a-f]{64}(\n\s+metadata:\n"
                                  r"\s+name: loaded-version\n)", r"\1<DIGEST>\2", text)
            assert found == 1, "the version of the gateway's configuration"
        if rel == "platform/model-names.json":
            doc = json.loads(text)
            for entry in doc["models"].values():
                entry["target"] = "<DIGEST>"  # under the key of this installation
            text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if rel in ("audit/papaia-ctl.jsonl", "audit/outbox/papaia-ctl.jsonl"):
            rows = [json.loads(line) for line in text.splitlines() if line]
            for row in rows:
                row["time"], row["correlation_id"] = "<TIME>", "<ID>"
                # The subject names the host account that ran the setup: a developer's
                # login locally, the runner's in CI. Any other subject stays as it is.
                if row.get("sub") == host_account:
                    row["sub"] = "host:<ACCOUNT>"
            text = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)
        # A generated key pair (service accounts) differs on every run; its place and
        # its PEM type are compared, not the key.
        text = _PRIVATE_KEY.sub(r"\1<GENERATED KEY>\3", text)
        digests[rel] = _digest(inst.normalise(text))
    return digests


def _ps_lines(inst: Installation) -> list[str]:
    """`docker ps` as a healthy installation answers it: one running container per
    declared service of the active profiles."""
    active = status.active_profiles(inst.config)
    project = status.compose_project(inst.config)
    lines = []
    for item in status.core_inventory(inst.repo, active):
        lines.append(
            ps_line(
                f"{project}-{item.service}-1",
                "running",
                "Up 2 hours (healthy)",
                item.service,
                f"papaia-{item.module}" if item.module != status.UNGROUPED_MODULE else "",
                item.role,
                project=project,
            )
        )
    return lines


def _probes() -> Probes:
    return Probes(
        disk_usage=lambda path: (500 * GIB, 400 * GIB),
        connect=lambda host, port: False,
        resolve=lambda host: doctor.RESOLVED,
        cert_enddate=lambda path, run: NOW + timedelta(days=365),
        meminfo=lambda: MemInfo(16 * GIB, 12 * GIB, 0, 0),
        loadavg=lambda: (0.3, 0.2, 0.1),
        cpu_count=lambda: 8,
        in_container=lambda: False,
        kernel_clock_synchronized=lambda: True,
        smtp_probe=lambda *args: smtp.ProbeResult(True, "ok", login="ok"),
        dev_root=Path("/papaia-test-has-no-devices"),
        realm_check=lambda config_dir, repo_root: (0, "Realm check: ok (0 deviation(s)).\n"),
        external_realm=lambda config_dir, repo_root: Findings(asked=3),
        litellm_admins=lambda config_dir, repo_root: None,
        # Every platform host answers without a cookie; no request leaves the test.
        http_get=lambda address, url, ca_file: (200, [], None),
    )


def _status_json(inst: Installation) -> str:
    report = status.collect(
        inst.config,
        inst.repo,
        include_addons=True,
        run=FakeDocker(_ps_lines(inst)),
        now=NOW,
    )
    return inst.normalise(status.to_json(report))


class _HealthyDocker(FakeDocker):
    """FakeDocker plus the `doctor modules` probe container, answered as a healthy
    installation answers it: every module in the kit /healthz form `ok` and a revocation
    list 5 s old. LiteLLM's probe answers ready, and the default model in 0.5 s."""

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        if cmd[:2] == ["docker", "exec"] and cmd[3:6] == ["python", "-I", "-c"]:
            self.calls.append(cmd)
            answer = {"ready": 200, "model": 200, "seconds": 0.5} if len(cmd) > 7 else {
                "ready": 200}
            return CommandResult(0, json.dumps(answer) + "\n", "")
        if cmd[:2] == ["docker", "run"] and (
            f"de.fidonis.role={module_health.PROBE_LABEL_ROLE}" in cmd
        ):
            self.calls.append(cmd)
            answer = [
                {"origin": origin,
                 "healthz": {"code": 200, "error": None, "body": '{"status": "ok"}'},
                 "metrics": {"code": 200, "error": None, "values": ["5"]}}
                for origin in json.loads(cmd[-1])
            ]
            return CommandResult(0, json.dumps(answer) + "\n", "")
        return super().__call__(cmd, timeout)


def _doctor_json(inst: Installation) -> str:
    report = doctor.run_checks(
        inst.config,
        inst.repo,
        run=_HealthyDocker(_ps_lines(inst)),
        probes=_probes(),
        now=NOW,
    )
    return inst.normalise(doctor.to_json(report))


def _backup_manifest(inst: Installation) -> str:
    """The manifest `backup` writes when every archive succeeds. `created_at` is the
    wall clock of the run and `started_at` depends on the time zone of the host: both are
    blanked, so the snapshot still pins that they are written."""
    project = status.compose_project(inst.config)
    existing = [(project, f"{project}_{key}") for key in backup.resolve_core_volumes(inst.repo)]
    plan = backup.build_plan(
        inst.config,
        inst.repo,
        inst.workspace / "backup",
        existing=existing,
        now=datetime(2026, 10, 1, 14, 0, 0),
    )
    common.ensure_dir(plan.snapshot)
    results = {artifact.archive: "ok" for artifact in plan.artifacts}
    manifest = backup.write_manifest(plan.snapshot, plan, results, papaia_version="1.0.0")
    manifest["created_at"] = "<TIME>"
    if "started_at" in manifest:
        manifest["started_at"] = "<TIME>"
    return inst.normalise(yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False))


def _defaults(inst: Installation) -> str:
    """The values the wizard pre-fills its questions from. A key appearing here for an
    existing installation is a question a repeated `setup` would newly ask."""
    values = defaults.compute_defaults(inst.config, inst.repo)
    return inst.normalise("".join(f"{key}={value}\n" for key, value in values.items()))


_SHIPPED_HOST_IDS = {"UID": "1000", "GID": "1000", "DOCKER_GID": "999"}


def _compose_version() -> str | None:
    try:
        done = subprocess.run(
            ["docker", "compose", "version", "--short"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 and done.stdout.strip() else None


def _compose_config(inst: Installation) -> str | None:
    """`docker compose config` of the core project as `start` assembles it, or None
    without a Docker CLI. The overrides are the ones `start` passes with `-f`.

    `setup` stamps the IDs of the host into `.env`, and `DOCKER_GID` only with a running
    daemon. Their shipped values go in through the environment, which wins over
    `--env-file`, so the digest does not depend on the machine."""
    envtree.materialize_core_env(inst.config, inst.repo)
    files = ["-f", str(inst.repo / "src" / "docker-compose.yml")]
    for override in sorted((inst.config / "overrides").glob("docker-compose.*.override.yml")):
        files += ["-f", str(override)]
    try:
        done = subprocess.run(
            [
                "docker",
                "compose",
                *files,
                "--env-file",
                str(inst.repo / "src" / ".env"),
                "config",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env={**os.environ, **_SHIPPED_HOST_IDS},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        pytest.fail(f"docker compose config failed:\n{done.stderr}")
    return inst.normalise(done.stdout)


# ─────────────────────────────────────────────────────────────────────────
# snapshot
# ─────────────────────────────────────────────────────────────────────────


def _snapshot(tmp_path: Path, name: str) -> dict:
    inst = Installation(tmp_path, FIXTURES[name])
    inst.setup(*inst.flags)
    first_tree = _tree_digests(inst)
    first_manifest = (inst.config / "deployment.yaml").read_text(encoding="utf-8")

    # A repeated `setup` without flags: what a bare re-run and `setup --env-only` hand
    # to the Python side. What it changes is pinned as well; on the `full` fixture that
    # is the profile order in `.env` and `deployment.yaml`, which predates this test.
    inst.setup()
    repeated_tree = _tree_digests(inst)

    # The Python half of `upgrade` on an unchanged release: new keys, a re-render
    # without flags, and the render `start` does before it brings the stack up.
    run_cli(inst.repo, inst.config, "sync-env")
    inst.setup()
    run_cli(inst.repo, inst.config, "render")
    upgraded_manifest = (inst.config / "deployment.yaml").read_text(encoding="utf-8")

    return {
        "tree": first_tree,
        "repeated_setup_changes": sorted(
            rel for rel in set(first_tree) | set(repeated_tree)
            if first_tree.get(rel) != repeated_tree.get(rel)
        ),
        "deployment_yaml": inst.normalise(first_manifest),
        "deployment_yaml_after_upgrade": inst.normalise(upgraded_manifest),
        "defaults": _defaults(inst),
        "status_json": _digest(_status_json(inst)),
        "doctor_json": _digest(_doctor_json(inst)),
        "backup_manifest": _digest(_backup_manifest(inst)),
        "compose": {"version": _compose_version(), "config": _maybe_digest(_compose_config(inst))},
    }


def _maybe_digest(text: str | None) -> str | None:
    return None if text is None else _digest(text)


def _load_golden() -> dict:
    if not GOLDEN.is_file():
        return {}
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def _save_golden(data: dict) -> None:
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_single_node_output_matches_the_golden_snapshot(tmp_path: Path, name: str) -> None:
    actual = _snapshot(tmp_path, name)
    golden = _load_golden()

    if UPDATE:
        golden[name] = actual
        _save_golden(golden)
        return

    assert name in golden, f"no golden snapshot for {name!r}; run with PAPAIA_UPDATE_GOLDEN=1"
    expected = golden[name]

    changed = sorted(
        rel for rel in set(expected["tree"]) | set(actual["tree"])
        if expected["tree"].get(rel) != actual["tree"].get(rel)
    )
    assert not changed, f"{name}: rendered config tree differs in {changed}"
    for key in (
        "repeated_setup_changes",
        "deployment_yaml",
        "deployment_yaml_after_upgrade",
        "defaults",
        "status_json",
        "doctor_json",
        "backup_manifest",
    ):
        assert actual[key] == expected[key], f"{name}: {key} differs from the golden snapshot"

    # The compose output depends on the Compose release that renders it, so it is only
    # compared on the release the snapshot was taken with.
    recorded, rendered = expected["compose"], actual["compose"]
    if REQUIRE_COMPOSE:
        assert rendered["config"] is not None, f"{name}: no docker compose to render with"
        assert rendered["version"] == recorded["version"], (
            f"{name}: docker compose {rendered['version']} cannot be compared with the snapshot "
            f"recorded with {recorded['version']}"
        )
    if rendered["config"] is not None and rendered["version"] == recorded["version"]:
        assert rendered["config"] == recorded["config"], (
            f"{name}: docker compose config differs from the golden snapshot "
            f"(rendered {rendered['config']}, recorded {recorded['config']})"
        )


def test_single_node_deployment_yaml_carries_no_topology(tmp_path: Path) -> None:
    inst = Installation(tmp_path, FIXTURES["full"])
    inst.setup(*inst.flags)
    inst.setup()
    assert "topology" not in deployment.load(inst.config)

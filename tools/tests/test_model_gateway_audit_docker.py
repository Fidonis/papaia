"""The model gateway delivers its audit outbox to papaia-audit, with real containers.

One Compose project: the core compose file of papaia-audit, with the own image
`ghcr.io/fidonis/papaia-audit` built from the checkout as in test_audit_docker.py, and the
pinned LiteLLM with its database, wired as the shipped compose file wires the gateway: the
route file, the outbox and its counter, the halt folder, the client folder of the audit
source `litellm` and the network `papaia-audit-ingest-net`. The certificate is the one
`start` issues for the profile `litellm` (lib/audit.py), the outbox the one the render
makes (lib/model_gateway.py). Then a module key's request above the class of its route is
refused by the class guard, and its audit row reaches papaia-audit as an event of the
source `litellm`, in a chain that verifies; the outbox is emptied and the numbering goes
on.

Needs Docker; skipped without it. Project and address range:
PAPAIA_GATEWAY_AUDIT_TEST_PROJECT and PAPAIA_GATEWAY_AUDIT_TEST_SUBNET (a /24), as for the
other live tests (live_names.py). Nothing is published on the host.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import live_names
import pytest
import yaml

from lib import audit, halt, model_gateway, model_routes, own_images, service_account_keys

REPO = Path(__file__).resolve().parents[2]
AUDIT_COMPOSE = REPO / "src" / "infra" / "audit" / "docker-compose.yml"
LITELLM_COMPOSE = REPO / "src" / "ai" / "litellm" / "docker-compose.yml"
PROJECT = live_names.project("gateway-audit-test", "PAPAIA_GATEWAY_AUDIT_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_GATEWAY_AUDIT_TEST_SUBNET")
IMAGE = f"{PROJECT}-audit:test"
INGEST_NET = "papaia-audit-ingest-net"
CORRELATION = "c0ffee00-2222-4333-8444-555566667777"
PREFIX = "${PAPAIA_CONFIG_DIR}/"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")

# Runs inside the LiteLLM container: one request to the gateway, given on stdin; prints
# {"status", "body", "headers"}.
_CALL = (
    "import json,sys,urllib.request,urllib.error\n"
    "r=json.load(sys.stdin)\n"
    "data=None if r['body'] is None else json.dumps(r['body']).encode()\n"
    "h={'Content-Type':'application/json'}\n"
    "h.update(r.get('headers') or {})\n"
    "q=urllib.request.Request('http://127.0.0.1:4000'+r['path'],data=data,method=r['method'],\n"
    "  headers=h)\n"
    "o=urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "try:\n"
    "  with o.open(q,timeout=60) as s: st,b,hd=s.status,s.read(),s.headers\n"
    "except urllib.error.HTTPError as e: st,b,hd=e.code,e.read(),e.headers\n"
    "except OSError as e: st,b,hd=None,str(type(e).__name__).encode(),{}\n"
    "print(json.dumps({'status':st,'body':b.decode('utf-8','replace'),\n"
    "  'headers':{k.lower():v for k,v in hd.items()}}))\n"
)


def _run(*args: str, env: dict | None = None, stdin: str | None = None, check: bool = True,
         timeout: int = 600) -> subprocess.CompletedProcess:  # fmt: skip
    return subprocess.run(
        list(args), input=stdin, capture_output=True, text=True, env=env, timeout=timeout,
        check=check,
    )


def _shipped(real: dict, config: Path, target: str) -> dict | str:
    """The shipped bind with this target, its source pointed at the test's configuration."""
    for mount in real["volumes"]:
        if isinstance(mount, dict) and mount.get("target") == target:
            assert mount["source"].startswith(PREFIX), mount
            return {**mount, "source": str(config / mount["source"][len(PREFIX):])}
        if isinstance(mount, str) and mount.split(":")[1] == target:
            assert mount.startswith(PREFIX), mount
            source, rest = mount[len(PREFIX):].split(":", 1)
            return f"{config / source}:{rest}"
    raise AssertionError(f"the gateway mounts nothing at {target}")


class Stack:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.config = root / "config"
        self.backup = root / "backup"
        self.override = root / "gateway.override.yml"
        self.master = "sk-" + secrets.token_hex(16)
        self.env = {
            **os.environ,
            "PAPAIA_CONFIG_DIR": str(self.config),
            "PAPAIA_BACKUP_DIR": str(self.backup),
            "UID": str(os.getuid()),
            "GID": str(os.getgid()),
        }

    def compose(self, *args: str, check: bool = True, stdin: str | None = None):
        return _run("docker", "compose", "-p", PROJECT, "-f", str(AUDIT_COMPOSE),
                    "-f", str(self.override), *args, env=self.env, check=check,
                    stdin=stdin)  # fmt: skip

    def call(self, method: str, path: str, body: object = None, *, key: str | None = None,
             headers: dict | None = None) -> dict:  # fmt: skip
        sent = dict(headers or {})
        if key is not None:
            sent["Authorization"] = f"Bearer {key}"
        request = json.dumps({"method": method, "path": path, "body": body, "headers": sent})
        result = self.compose("exec", "-T", "litellm", "python", "-I", "-c", _CALL,
                              stdin=request)  # fmt: skip
        return json.loads(result.stdout.strip().splitlines()[-1])

    def events(self) -> list[dict]:
        secret = self.config / "infra" / "audit" / "secrets" / "db-read-password"
        result = self.compose(
            "exec", "-T", "-e", f"PGPASSWORD={secret.read_text()}", "papaia-audit-db",
            "psql", "-h", "127.0.0.1", "-U", "audit_read", "-d", "audit", "-At",
            "-v", "ON_ERROR_STOP=1", "-c",
            "SELECT json_build_object('seq', seq, 'body', body)::text FROM audit.event "
            "WHERE source = 'litellm' ORDER BY seq",
        )  # fmt: skip
        return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]

    def events_until(self, count: int, within: float = 90) -> list[dict]:
        deadline = time.monotonic() + within
        while True:
            found = self.events()
            if len(found) >= count or time.monotonic() > deadline:
                return found
            time.sleep(2)

    @property
    def outbox(self) -> Path:
        return self.config / "audit" / "outbox" / "litellm.jsonl"


def _write_gateway_files(st: Stack) -> None:
    """What `render` and `start` leave for the gateway: its configuration (the shipped one
    with one alias), the route file, the outbox, the halt folder and the certificate of
    the audit source litellm."""
    (st.config / ".env").write_text(
        f"PAPAIA_BACKUP_DIR={st.backup}\nCOMPOSE_PROFILES=audit,litellm\n", encoding="utf-8"
    )
    shipped = yaml.safe_load((REPO / "src/ai/litellm/config.yaml").read_text("utf-8"))
    model_gateway.register_memory_hook(shipped["litellm_settings"])  # as the render does
    shipped["model_list"] = [{
        "model_name": "papaia-chat",
        "litellm_params": {"model": "hosted_vllm/stand-in", "api_base": "http://127.0.0.1:9/v1",
                           "api_key": "unused"},
    }]  # fmt: skip
    gateway = st.config / "ai" / "litellm"
    gateway.mkdir(parents=True)
    (gateway / "config.yaml").write_text(yaml.safe_dump(shipped), encoding="utf-8")
    (gateway / "model-routes.json").write_text(json.dumps({
        "format": model_routes.FORMAT, "generated_at": "2026-11-29T10:00:00Z",
        "routes": {"papaia-chat": "internal"},
    }), encoding="utf-8")  # fmt: skip
    assert model_gateway.ensure_outbox(st.config)
    halt.ensure_dir(st.config)
    known = audit.declared_profiles(audit.core_compose_files(REPO))
    result = audit.ensure_source_certificates(st.config, ["audit", "litellm"],
                                              known_profiles=known)  # fmt: skip
    # The profile audit also issues papaia-ctl's own certificate (audit.HOST_SOURCES).
    assert [(entry.source, entry.reason) for entry in result.issued] == [
        ("litellm", "missing"), ("papaia-ctl", "missing")
    ]


def _override(st: Stack, own_services: list[str]) -> dict:
    real_doc = yaml.safe_load(LITELLM_COMPOSE.read_text(encoding="utf-8"))
    real = real_doc["services"]["litellm"]
    assert INGEST_NET in real["networks"]
    environment = {k: v for k, v in real["environment"].items() if k != "SSL_CERT_FILE"}
    assert environment["PAPAIA_AUDIT_URL"] == "https://papaia-audit:8443/v1/ingest"
    environment.update(
        DATABASE_URL="postgresql://llmproxy:test-db-password@litellm-db:5432/litellm",
        LITELLM_MASTER_KEY=st.master,
        LITELLM_SALT_KEY="sk-" + secrets.token_hex(16),
    )
    quarters = list(SUBNET.subnets(new_prefix=SUBNET.prefixlen + 2))
    return {
        "services": {
            **{name: {"image": IMAGE} for name in own_services},
            "litellm": {
                "image": real["image"],
                "user": real["user"],
                "environment": environment,
                "command": ["--config=/app/config.yaml"],
                "volumes": [
                    f"{st.config / 'ai/litellm/config.yaml'}:/app/config.yaml:ro",
                    f"{REPO / 'src/ai/litellm/papaia_hooks.py'}:/app/papaia_hooks.py:ro",
                    *(_shipped(real, st.config, target) for target in (
                        "/app/model-routes.json", "/run/papaia-audit/litellm.jsonl",
                        "/run/papaia-audit/litellm.seq", "/run/papaia-halt",
                        "/run/papaia/audit",
                    )),
                ],
                "depends_on": {"litellm-db": {"condition": "service_healthy"}},
                "networks": ["gateway-net", INGEST_NET],
            },
            "litellm-db": {
                "image": real_doc["services"]["litellm-db"]["image"],
                "environment": {
                    "POSTGRES_DB": "litellm",
                    "POSTGRES_USER": "llmproxy",
                    "POSTGRES_PASSWORD": "test-db-password",
                },
                "healthcheck": real_doc["services"]["litellm-db"]["healthcheck"],
                "networks": ["gateway-net"],
            },
        },
        "networks": {
            "papaia-audit-net": {"ipam": {"config": [{"subnet": str(quarters[0])}]}},
            INGEST_NET: {"ipam": {"config": [{"subnet": str(quarters[1])}]}},
            "papaia-audit-idp-net": {"ipam": {"config": [{"subnet": str(quarters[2])}]}},
            "gateway-net": {
                "internal": True, "ipam": {"config": [{"subnet": str(quarters[3])}]},
            },
        },
    }


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Iterator[Stack]:
    st = Stack(tmp_path_factory.mktemp("gateway-audit"))
    st.config.mkdir()
    st.backup.mkdir()
    audit.prepare(st.config)
    _write_gateway_files(st)
    audit.ensure_heads_folder(st.config)
    # The report account's key folder exists before the start, as `papaia-ctl render`
    # makes it; Compose must not create it.
    service_account_keys.KeyStore(st.config / "security" / "service-accounts").generate(
        "svc-papaia-audit-report"
    )
    (own,) = [i for i in own_images.load(REPO) if "papaia-audit" in i.services]
    context = own_images.stage_context(REPO, own, st.root / "build")
    built = _run("docker", "buildx", "build", "--load", "--provenance=false", "-t", IMAGE,
                 "-f", str(context / own.dockerfile), str(context), check=False)  # fmt: skip
    assert built.returncode == 0, built.stderr
    st.override.write_text(yaml.safe_dump(_override(st, list(own.services))), encoding="utf-8")
    try:
        st.compose("--profile", "audit", "up", "-d", "--wait")
        deadline = time.monotonic() + 240
        while st.call("GET", "/health/liveliness")["status"] != 200:
            assert time.monotonic() < deadline, st.compose("logs", "--tail", "40", "litellm",
                                                           check=False).stdout  # fmt: skip
            time.sleep(3)
        yield st
    finally:
        st.compose("--profile", "audit", "down", "-v", "--remove-orphans", check=False)
        _run("docker", "image", "rm", IMAGE, check=False)


def test_a_refusal_of_the_class_guard_reaches_papaia_audit_as_the_source_litellm(stack: Stack):
    created = stack.call("POST", "/key/generate", {
        "key_alias": "module-probe",
        "metadata": {"papaia_need_classes": {"papaia-chat": "internal"}},
    }, key=stack.master)  # fmt: skip
    assert created["status"] == 200, created
    key = json.loads(created["body"])["key"]
    marker = "REFUSED-" + secrets.token_hex(8)

    # Above the route class (internal): refused before any backend call.
    answer = stack.call("POST", "/v1/chat/completions", {
        "model": "papaia-chat", "messages": [{"role": "user", "content": marker}],
    }, key=key, headers={"x-papaia-data-class": "personal",
                         "x-papaia-correlation-id": CORRELATION})  # fmt: skip
    assert answer["status"] == 403, answer
    assert answer["headers"]["x-papaia-error-code"] == "class_exceeded"

    (event,) = stack.events_until(1)
    row = event["body"]
    assert event["seq"] == 1 and row["source_seq"] == 1
    assert row["writer"] == "litellm/class-guard"
    assert row["correlation_id"] == CORRELATION
    assert (row["error_code"], row["data_class"]) == ("class_exceeded", "personal")
    assert row["sub"] == row["azp"] == "module-probe"
    assert marker not in json.dumps(row) and key not in json.dumps(row)
    # Delivered rows leave the outbox; the counter keeps the number.
    deadline = time.monotonic() + 30
    while stack.outbox.read_bytes() and time.monotonic() < deadline:
        time.sleep(1)
    assert stack.outbox.read_bytes() == b""
    assert stack.outbox.with_name("litellm.seq").read_text("ascii").strip() == "1"

    # The next refusal continues the chain of the source.
    answer = stack.call("POST", "/v1/chat/completions", {
        "model": "papaia-chat", "messages": [{"role": "user", "content": marker}],
    }, key=key, headers={"x-papaia-data-class": "internal, personal"})  # fmt: skip
    assert answer["status"] == 400, answer
    events = stack.events_until(2)
    assert [(e["seq"], e["body"]["source_seq"]) for e in events] == [(1, 1), (2, 2)]
    assert events[1]["body"]["error_code"] == "invalid_data_class"

    verified = stack.compose("exec", "-T", "papaia-audit", "python3", "-I", "-m",
                             "papaia_audit", "verify", "--source", "litellm",
                             check=False)  # fmt: skip
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "litellm: valid (2 events" in verified.stdout
    logs = stack.compose("logs", "--no-color", "litellm", check=False)
    assert "papaia_audit_delivery: failed" not in logs.stdout + logs.stderr
    assert marker not in logs.stdout + logs.stderr

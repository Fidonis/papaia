"""The model gateway with real containers (PLT-41-A1 with a stand-in model, PLT-67).

A configuration set up with `--local-ai` is rendered as `papaia-ctl` renders it: the
named default model routes to the `localai` service, and the aliases point at it. The
pinned LiteLLM and its database start with that configuration; a small OpenAI-compatible
server stands in for LocalAI under its service name, so no model has to be downloaded.
Then:

* a module gets its own key through the core (`lib.model_gateway`), and with that key
  `GET /v1/models` lists the aliases only and a minimal chat request to an alias returns
  200 with an answer; the model itself is refused;
* a marker sent in that request is found nowhere in the gateway's database (dump and
  data files) or its log, while the usage of the module key is counted, without a
  person;
* the gateway mounts the folder of the platform halt as the shipped Compose file does;
  with the halt set, the module key is refused with `platform_halt`, and served again
  once it is lifted;
* the gateway mounts the route file and its audit outbox as the shipped Compose file
  does; the class guard reads the header `x-papaia-data-class` where the pinned LiteLLM
  hands it over: a module request above the class of its route is refused with
  `class_exceeded`, the recording of the stand-in model stays empty, the marker of the
  refused request is found nowhere in the gateway's database and log, and the refusal is
  one audit row with the correlation id; a request at the route class is answered; the
  master key is not judged; a module key reaches no route outside its list (the text
  completion among them);
* a module request whose body names a routing field is refused with
  `routing_field_refused` before the stand-in model, while a key with router settings of
  its own, which LiteLLM adds to the request itself, is served;
* revoking the key writes `key_revoke` into the erasure journal `model-gateway`, and
  the key stops working;
* with the profiles work and voice and without LibreChat, the workplace key has a
  recording transcribed and a text turned into speech by stand-ins of the two engines; a
  request above the class of a voice route is refused before the engine, and neither the
  audio nor the text is found in the gateway's database and log.

Needs Docker; skipped without it. The Compose project and the address range can be set
with PAPAIA_MODEL_GATEWAY_TEST_PROJECT and PAPAIA_MODEL_GATEWAY_TEST_SUBNET so the test
does not collide with other stacks on the same host. Nothing is published on the host.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import live_names
import pytest
import yaml

from lib import common, envtree, halt, model_file, model_gateway, render_core, resolve
from lib import secrets as core_secrets
from tests.test_render_core import _install_voice_module

REPO = Path(__file__).resolve().parents[2]
LITELLM_COMPOSE = REPO / "src" / "ai" / "litellm" / "docker-compose.yml"
PROJECT = live_names.project("model-gateway-test", "PAPAIA_MODEL_GATEWAY_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_MODEL_GATEWAY_TEST_SUBNET")
MODULE = "probe"
# Where papaia_hooks looks for the halt file, the route file and its outbox.
HALT_MOUNT = "/run/papaia-halt"
ROUTES_MOUNT = "/app/model-routes.json"
OUTBOX_MOUNTS = ("/run/papaia-audit/litellm.jsonl", "/run/papaia-audit/litellm.seq")
MARKER = "MARK-" + secrets.token_hex(8)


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

# Stands in for LocalAI: answers every chat request with a fixed text, and only with
# the key LiteLLM is configured to send (LOCALAI_API_KEY). Every request it receives is
# recorded, body included, in /tmp/recording.jsonl inside its container.
_LOCALAI = (
    "import http.server,json,os,time\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        raw=self.rfile.read(int(self.headers.get('Content-Length','0')))\n"
    "        with open('/tmp/recording.jsonl','a') as f:\n"
    "            f.write(json.dumps({'path':self.path,\n"
    "                'body':raw.decode('utf-8','replace')})+'\\n')\n"
    "        if self.headers.get('Authorization')!='Bearer '+os.environ['LOCALAI_API_KEY']:\n"
    "            self.send_response(401);self.end_headers();return\n"
    "        body=json.dumps({'id':'c','object':'chat.completion','created':int(time.time()),\n"
    "            'model':'local','choices':[{'index':0,'finish_reason':'stop',\n"
    "            'message':{'role':'assistant','content':'pong'}}],\n"
    "            'usage':{'prompt_tokens':3,'completion_tokens':1,'total_tokens':4}}).encode()\n"
    "        self.send_response(200);self.send_header('Content-Type','application/json')\n"
    "        self.send_header('Content-Length',str(len(body)));self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self,*a):pass\n"
    "http.server.ThreadingHTTPServer(('',8080),H).serve_forever()\n"
)

# Stands in for speaches (port 8000) and chatterbox (port 8004): transcribes every upload
# to a fixed text and answers every speech request with fixed bytes, both built from the
# SPOKEN_MARKER of the test, and records every request like the stand-in above.
_SPEECH = (
    "import http.server,json,os,threading\n"
    "M=os.environ['SPOKEN_MARKER']\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        raw=self.rfile.read(int(self.headers.get('Content-Length','0')))\n"
    "        with open('/tmp/recording.jsonl','a') as f:\n"
    "            f.write(json.dumps({'path':self.path,\n"
    "                'body':raw.decode('utf-8','replace')})+'\\n')\n"
    "        if self.path.endswith('/audio/speech'):\n"
    "            kind,body='audio/mpeg',('SPOKEN-'+M).encode()\n"
    "        else:\n"
    "            kind,body='application/json',json.dumps({'text':'HEARD-'+M}).encode()\n"
    "        self.send_response(200);self.send_header('Content-Type',kind)\n"
    "        self.send_header('Content-Length',str(len(body)));self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self,*a):pass\n"
    "for port in (8000,8004):\n"
    "    s=http.server.ThreadingHTTPServer(('',port),H)\n"
    "    threading.Thread(target=s.serve_forever,daemon=True).start()\n"
    "threading.Event().wait()\n"
)

# Runs inside the LiteLLM container as a module would call it: the module key comes in on
# stdin with the request; prints {"status", "body"}.
_MODULE_CALL = (
    "import json,sys,urllib.request,urllib.error\n"
    "r=json.load(sys.stdin)\n"
    "data=None if r['body'] is None else json.dumps(r['body']).encode()\n"
    "h={'Authorization':'Bearer '+r['key'],'Content-Type':'application/json'}\n"
    "if r.get('upload') is not None:\n"
    "  b='papaia-test-boundary'\n"
    "  h['Content-Type']='multipart/form-data; boundary='+b\n"
    "  data=''.join('--%s\\r\\nContent-Disposition: form-data; name=\"%s\"\\r\\n\\r\\n%s\\r\\n'\n"
    "    %(b,k,v) for k,v in r['body'].items()).encode()\n"
    "  data+=('--%s\\r\\nContent-Disposition: form-data; name=\"file\"; filename=\"speech.webm\"'\n"
    "    '\\r\\nContent-Type: audio/webm\\r\\n\\r\\n%s\\r\\n--%s--\\r\\n'\n"
    "    %(b,r['upload'],b)).encode()\n"
    "h.update(r.get('headers') or {})\n"
    "q=urllib.request.Request('http://127.0.0.1:4000'+r['path'],data=data,method=r['method'],\n"
    "  headers=h)\n"
    "o=urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "try:\n"
    "  with o.open(q,timeout=60) as s: st,b,hd=s.status,s.read(),s.headers\n"
    "except urllib.error.HTTPError as e: st,b,hd=e.code,e.read(),e.headers\n"
    "print(json.dumps({'status':st,'body':b.decode('utf-8','replace'),\n"
    "  'headers':{k.lower():v for k,v in hd.items()}}))\n"
)


def _run(*args: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args), input=stdin, capture_output=True, text=True, timeout=300, check=check
    )


def _install_localai(repo_root: Path) -> None:
    target = repo_root / "src" / "ai" / "localai"
    for path in (REPO / "src" / "ai" / "localai" / "models").glob("*.yaml"):
        shutil.copy(path, target / "models" / path.name)
    shutil.copy(REPO / "src" / "ai" / "localai" / "models.txt", target / "models.txt")
    root = repo_root / "src" / "docker-compose.yml"
    doc = yaml.safe_load(root.read_text(encoding="utf-8")) or {}
    doc.setdefault("include", []).append({"path": "./ai/localai/docker-compose.yml"})
    root.write_text(yaml.safe_dump(doc), encoding="utf-8")
    # The shipped gateway configuration, not the fixture's.
    shutil.copy(REPO / "src/ai/litellm/config.yaml", repo_root / "src/ai/litellm/config.yaml")


def _set_up_with_local_ai(repo_root: Path, config_dir: Path, backup: Path,
                          *profiles: str, further: tuple[dict, ...] = (),
                          own: str = "") -> None:
    """`papaia-ctl setup --local-ai` as far as the gateway is concerned, with the further
    `profiles`, then the render; `further` are models of the operator's overlay, `own` is
    the operator's models.yaml."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree = core_secrets.generate_missing_secrets(tree, envtree.load_seed_tree(repo_root))
    args = resolve.SetupArgs(
        config_dir=config_dir,
        app_host="http://host.docker.internal",
        non_interactive=True,
        enable_local_ai=True,
    )
    tree = resolve.resolve_hostnames(tree, args)
    tree = resolve.resolve_multi_env(tree, args)
    tree = resolve.resolve_reverse_proxy(tree, args)
    tree = resolve.resolve_local_ai(tree, args)
    tree = resolve.resolve_localai_variant(tree, args)
    tree = resolve.resolve_default_model(tree, args)
    root = tree[""]
    root["COMPOSE_PROJECT_NAME"] = PROJECT
    # papaia-embed onto the same stand-in, so the class guard is seen on /v1/embeddings.
    root["PAPAIA_DEFAULT_EMBED_MODEL"] = model_gateway.CPU_DEFAULT
    root["COMPOSE_PROFILES"] = ",".join([root["COMPOSE_PROFILES"], "lifecycle", *profiles])
    root["PAPAIA_BACKUP_DIR"] = str(backup)
    envtree.persist_tree(tree, config_dir, repo_root)
    if further:
        overlay = config_dir / "overlay" / "ai" / "litellm" / "config.yaml"
        overlay.parent.mkdir(parents=True, exist_ok=True)
        overlay.write_text(yaml.safe_dump({"model_list": list(further)}), encoding="utf-8")
    if own:
        models = config_dir / model_file.MODELS_FILE
        models.parent.mkdir(parents=True, exist_ok=True)
        models.write_text(own, encoding="utf-8")
    render_core.render(config_dir, repo_root)


def _halt_mount(real: dict, config_dir: Path) -> dict:
    """The shipped bind of the halt folder, pointed at the test's configuration. Without
    it the hook fails closed and refuses every request (docs/halt.md)."""
    (mount,) = [
        m for m in real["litellm"]["volumes"]
        if isinstance(m, dict) and m.get("target") == HALT_MOUNT
    ]  # fmt: skip
    prefix = "${PAPAIA_CONFIG_DIR}/"
    assert mount["source"].startswith(prefix), mount
    return {**mount, "source": str(config_dir / mount["source"][len(prefix):])}


def _mounts(real: dict, config_dir: Path, *targets: str) -> list[dict]:
    """The shipped binds with these targets, pointed at the test's configuration."""
    prefix = "${PAPAIA_CONFIG_DIR}/"
    found = []
    for target in targets:
        (mount,) = [
            m for m in real["litellm"]["volumes"]
            if isinstance(m, dict) and m.get("target") == target
        ]  # fmt: skip
        assert mount["source"].startswith(prefix), mount
        found.append({**mount, "source": str(config_dir / mount["source"][len(prefix):])})
    return found


def _compose_file(
    tmp_path: Path, config_dir: Path, master_key: str, local_key: str, *, speech: bool = False
) -> Path:
    real = yaml.safe_load(LITELLM_COMPOSE.read_text(encoding="utf-8"))["services"]
    environment = {
        k: v for k, v in real["litellm"]["environment"].items() if k != "SSL_CERT_FILE"
    }
    environment.update(
        DATABASE_URL="postgresql://llmproxy:test-db-password@litellm-db:5432/litellm",
        LITELLM_MASTER_KEY=master_key,
        LITELLM_SALT_KEY="sk-" + secrets.token_hex(16),
        LOCALAI_API_KEY=local_key,
    )
    (tmp_path / "localai.py").write_text(_LOCALAI, encoding="utf-8")
    doc = {
        "name": PROJECT,
        "services": {
            "litellm": {
                "image": real["litellm"]["image"],
                "user": real["litellm"]["user"],
                "environment": environment,
                "command": ["--config=/app/config.yaml"],
                "volumes": [
                    f"{config_dir / 'ai/litellm/config.yaml'}:/app/config.yaml:ro",
                    f"{REPO / 'src/ai/litellm/papaia_hooks.py'}:/app/papaia_hooks.py:ro",
                    _halt_mount(real, config_dir),
                    *_mounts(real, config_dir, ROUTES_MOUNT, *OUTBOX_MOUNTS),
                ],
                "depends_on": {"litellm-db": {"condition": "service_healthy"}},
            },
            "litellm-db": {
                "image": real["litellm-db"]["image"],
                "environment": {
                    "POSTGRES_DB": "litellm",
                    "POSTGRES_USER": "llmproxy",
                    "POSTGRES_PASSWORD": "test-db-password",
                },
                "volumes": ["litellm-postgresql:/var/lib/postgresql/data"],
                "healthcheck": real["litellm-db"]["healthcheck"],
            },
            "localai": {
                "image": "python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930"
                "093949194a65c365dfb1b0fe13a4fa5b",
                "environment": {"LOCALAI_API_KEY": local_key},
                "volumes": [f"{tmp_path / 'localai.py'}:/localai.py:ro"],
                "command": ["python", "-I", "/localai.py"],
            },
        },
        "networks": {
            "default": {
                "name": f"{PROJECT}-net",
                "internal": True,
                "ipam": {"config": [{"subnet": str(SUBNET)}]},
            }
        },
        "volumes": {"litellm-postgresql": {"name": f"{PROJECT}-litellm-postgresql"}},
    }
    if speech:
        environment["VOICE_API_KEY"] = "test-voice-key"
        (tmp_path / "speech.py").write_text(_SPEECH, encoding="utf-8")
        doc["services"]["speech"] = {
            "image": doc["services"]["localai"]["image"],
            "environment": {"SPOKEN_MARKER": MARKER},
            "volumes": [f"{tmp_path / 'speech.py'}:/speech.py:ro"],
            "command": ["python", "-I", "/speech.py"],
            "networks": {"default": {"aliases": ["speaches", "chatterbox"]}},
        }
    path = tmp_path / "compose.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


@pytest.fixture
def gateway(request, tmp_path, repo_root, config_dir):
    """The gateway of an installation with the local engines. Parametrized with True also
    with the profiles work and voice, and without LibreChat; parametrized with a tuple of
    entries, with these models of the operator's overlay; with a text, with this
    models.yaml."""
    param = getattr(request, "param", ())
    speech = param is True
    own = param if isinstance(param, str) else ""
    backup = tmp_path / "backup"
    backup.mkdir()
    _install_localai(repo_root)
    if speech:
        _install_voice_module(repo_root)
    _set_up_with_local_ai(
        repo_root, config_dir, backup, *(("work", "voice") if speech else ()),
        further=() if speech or own else param, own=own,
    )
    (config_dir / "addons" / MODULE).mkdir(parents=True)
    (config_dir / "addons" / MODULE / ".env").write_text("PROBE=1\n", encoding="utf-8")
    master = "sk-" + secrets.token_hex(16)
    compose = _compose_file(tmp_path, config_dir, master, secrets.token_hex(16), speech=speech)
    base = ["docker", "compose", "-p", PROJECT, "-f", str(compose)]
    try:
        _run(*base, "up", "-d", "--wait", "litellm-db", "localai",
             *(("speech",) if speech else ()))
        _run(*base, "up", "-d", "litellm")
        yield {"config_dir": config_dir, "repo_root": repo_root, "backup": backup,
               "compose": base, "master": master}
    finally:
        _run(*base, "down", "-v", "--remove-orphans", check=False)


def _container(service: str) -> str:
    out = _run(
        "docker", "ps", "-q",
        "--filter", f"label=com.docker.compose.project={PROJECT}",
        "--filter", f"label=com.docker.compose.service={service}",
    ).stdout.split()  # fmt: skip
    assert len(out) == 1, out
    return out[0]


def _call(key: str, method: str, path: str, body: object = None,
          headers: dict | None = None, upload: str | None = None) -> dict:
    request = json.dumps({"key": key, "method": method, "path": path, "body": body,
                          "headers": headers or {}, "upload": upload})
    result = _run("docker", "exec", "-i", _container("litellm"), "python", "-I", "-c",
                  _MODULE_CALL, stdin=request)
    return json.loads(result.stdout.strip().splitlines()[-1])


def _as_module(key: str, method: str, path: str, body: object = None) -> tuple[int, str]:
    doc = _call(key, method, path, body)
    return doc["status"], doc["body"]


def _recording(service: str = "localai") -> list[dict]:
    result = _run("docker", "exec", _container(service), "cat", "/tmp/recording.jsonl",
                  check=False)
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def _chat_until(key: str, chat: dict, wanted: int, within: float = 60) -> tuple[int, str]:
    deadline = time.monotonic() + within
    while True:
        status, body = _as_module(key, "POST", "/v1/chat/completions", chat)
        if status == wanted or time.monotonic() > deadline:
            return status, body
        time.sleep(2)


def _psql(sql: str) -> str:
    return _run("docker", "exec", _container("litellm-db"), "psql", "-U", "llmproxy",
                "-d", "litellm", "-Atc", sql).stdout.strip()


def test_local_ai_serves_the_alias_to_a_module_key_and_keeps_no_contents(gateway):
    config_dir, repo_root = gateway["config_dir"], gateway["repo_root"]
    rendered = yaml.safe_load((config_dir / "ai/litellm/config.yaml").read_text("utf-8"))
    assert {e["model_name"] for e in rendered["model_list"]} >= {
        "papaia-chat", "papaia-structured", model_gateway.CPU_DEFAULT
    }

    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    outcome = model_gateway.ensure_module_key(
        config_dir, repo_root, MODULE, ["papaia-chat", "papaia-structured"], admin,
        need_classes={"papaia-chat": "internal", "papaia-structured": "internal"},
    )
    assert outcome == "created"
    key = common.parse_env_file(config_dir / "addons" / MODULE / ".env")["PAPAIA_MODEL_KEY"]
    token = hashlib.sha256(key.encode()).hexdigest()

    status, body = _as_module(key, "GET", "/v1/models")
    assert status == 200, body
    assert sorted(m["id"] for m in json.loads(body)["data"]) == [
        "papaia-chat", "papaia-structured"
    ]
    status, body = _as_module(key, "POST", "/v1/chat/completions", {
        "model": "papaia-chat",
        "messages": [{"role": "user", "content": f"say pong {MARKER}"}],
    })
    assert status == 200, body
    assert json.loads(body)["choices"][0]["message"]["content"] == "pong"
    status, _ = _as_module(key, "POST", "/v1/chat/completions", {
        "model": model_gateway.CPU_DEFAULT,
        "messages": [{"role": "user", "content": "x"}],
    })
    assert status == 403, "a module key reaches the aliases only"

    # The usage is counted per module key (written in batches), without a person.
    deadline = time.monotonic() + 120
    rows = ""
    while time.monotonic() < deadline:
        rows = _psql('select api_key, count(*), coalesce(max("user"), \'\') '
                     'from "LiteLLM_SpendLogs" group by api_key')
        if rows:
            break
        time.sleep(3)
    # One counter row, for the module key (the refused call is counted as well), no person.
    (row,) = rows.splitlines()
    api_key, count, user = row.split("|")
    assert (api_key, user) == (token, "") and int(count) >= 1, rows

    dump = _run("docker", "exec", _container("litellm-db"), "pg_dump", "-U", "llmproxy",
                "-d", "litellm", "--data-only").stdout
    assert token in dump and MARKER not in dump
    files = _run("docker", "exec", _container("litellm-db"), "grep", "-rl", MARKER,
                 "/var/lib/postgresql/data", check=False)
    assert files.returncode == 1 and files.stdout == "", files.stdout
    logs = _run("docker", "logs", _container("litellm"))
    assert MARKER not in logs.stdout + logs.stderr

    # The halt reaches the gateway through the mounted folder, and lifting it serves again,
    # each within the 60 s docs/halt.md allows for model calls (a bind mount of the host
    # folder may show the renamed file a little late).
    chat = {"model": "papaia-chat", "messages": [{"role": "user", "content": "say pong"}]}
    halt.set_halt(config_dir, "probe")
    status, body = _chat_until(key, chat, 503)
    assert status == 503 and "platform_halt" in body, body
    halt.clear_halt(config_dir, "probe over")
    status, body = _chat_until(key, chat, 200)
    assert status == 200, body

    assert model_gateway.revoke_module_key(
        config_dir, repo_root, MODULE, admin, reason="addon_uninstall"
    ) == "revoked"
    status, _ = _as_module(key, "GET", "/v1/models")
    assert status == 401
    journal = gateway["backup"] / "erasure-journal" / "model-gateway.jsonl"
    (entry,) = [json.loads(line) for line in journal.read_text("utf-8").splitlines()]
    assert (entry["kind"], entry["object_ref"]) == ("key_revoke", token)
    assert key not in journal.read_text("utf-8")


def test_the_class_guard_refuses_above_the_route_before_the_backend(gateway):
    """T61 at the gateway, with the pinned image: the route class is `internal` (no
    operator decision); flow declares `confidential` for papaia-structured."""
    config_dir, repo_root = gateway["config_dir"], gateway["repo_root"]
    routes = json.loads((config_dir / "ai/litellm/model-routes.json").read_text("utf-8"))
    assert routes["routes"]["papaia-structured"] == "internal"
    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    need = {"papaia-chat": "internal", "papaia-structured": "confidential",
            "papaia-embed": "internal"}
    aliases = sorted(need)
    assert model_gateway.ensure_module_key(
        config_dir, repo_root, MODULE, aliases, admin, need_classes=need) == "created"
    # LiteLLM lists the route list back: the key is kept at the next start.
    assert model_gateway.ensure_module_key(
        config_dir, repo_root, MODULE, aliases, admin, need_classes=need) == "unchanged"
    key = common.parse_env_file(config_dir / "addons" / MODULE / ".env")["PAPAIA_MODEL_KEY"]
    token = hashlib.sha256(key.encode()).hexdigest()
    refused_marker = "REFUSED-" + secrets.token_hex(8)
    correlation = "c0ffee00-1111-4222-8333-444455556666"

    # Above the route (below the declared class): refused, nothing reaches the model.
    before = _recording()
    doc = _call(key, "POST", "/v1/chat/completions", {
        "model": "papaia-structured",
        "messages": [{"role": "user", "content": f"payroll {refused_marker}"}],
    }, {"x-papaia-data-class": "personal", "x-papaia-correlation-id": correlation})
    assert doc["status"] == 403, doc
    body = json.loads(doc["body"])
    assert body["error"]["provider_specific_fields"]["error"]["code"] == "class_exceeded"
    assert doc["headers"]["x-papaia-error-code"] == "class_exceeded"
    assert doc["headers"]["x-papaia-correlation-id"] == correlation
    # Without the header the declared class (confidential) is judged: refused as well.
    doc = _call(key, "POST", "/v1/chat/completions", {
        "model": "papaia-structured",
        "messages": [{"role": "user", "content": f"payroll {refused_marker}"}],
    })
    assert doc["status"] == 403 and doc["headers"]["x-papaia-error-code"] == "class_exceeded"
    # The other judged routes: the unversioned twin and the embeddings.
    for path, payload in (
        ("/chat/completions", {"model": "papaia-structured",
                               "messages": [{"role": "user", "content": refused_marker}]}),
        ("/v1/embeddings", {"model": "papaia-embed", "input": refused_marker}),
        ("/embeddings", {"model": "papaia-embed", "input": refused_marker}),
    ):
        doc = _call(key, "POST", path, payload, {"x-papaia-data-class": "personal"})
        assert doc["status"] == 403, (path, doc)
        assert doc["headers"].get("x-papaia-error-code") == "class_exceeded", (path, doc)
    # A malformed header.
    doc = _call(key, "POST", "/v1/chat/completions", {
        "model": "papaia-chat", "messages": [{"role": "user", "content": refused_marker}],
    }, {"x-papaia-data-class": "internal, personal"})
    assert doc["status"] == 400 and doc["headers"]["x-papaia-error-code"] == "invalid_data_class"
    assert _recording() == before, "a refused request reached the model"

    # At the route class: answered.
    doc = _call(key, "POST", "/v1/chat/completions", {
        "model": "papaia-structured", "messages": [{"role": "user", "content": "say pong"}],
    }, {"x-papaia-data-class": "internal"})
    assert doc["status"] == 200, doc
    assert len(_recording()) == len(before) + 1

    # The master key is not judged.
    doc = _call(gateway["master"], "POST", "/v1/chat/completions", {
        "model": "papaia-chat", "messages": [{"role": "user", "content": "say pong"}],
    }, {"x-papaia-data-class": "professional_secret"})
    assert doc["status"] == 200, doc

    # A module key reaches no route outside its list.
    for method, path, payload in (
        ("POST", "/v1/completions", {"model": "papaia-chat", "prompt": refused_marker}),
        ("POST", "/completions", {"model": "papaia-chat", "prompt": refused_marker}),
        ("POST", "/v1/responses", {"model": "papaia-chat", "input": refused_marker}),
        ("GET", "/v1/files", None),
        ("GET", "/key/info", None),
        ("POST", "/utils/token_counter", {"model": "papaia-chat", "messages": []}),
    ):
        assert _call(key, method, path, payload)["status"] == 403, path
    assert _call(key, "GET", "/v1/models")["status"] == 200

    # One audit row per refusal, without content, key or key hash.
    outbox = config_dir / "audit" / "outbox" / "litellm.jsonl"
    rows = [json.loads(line) for line in outbox.read_text("utf-8").splitlines()]
    assert [r["error_code"] for r in rows] == ["class_exceeded"] * 5 + ["invalid_data_class"]
    assert [r["source_seq"] for r in rows] == [1, 2, 3, 4, 5, 6]
    assert rows[0]["correlation_id"] == correlation
    assert rows[0]["sub"] == rows[0]["azp"] == f"module-{MODULE}"
    assert [r["data_class"] for r in rows] == [
        "confidential" if i == 1 else "personal" for i in range(5)
    ] + [None]
    assert [r["object_ref"]["id"] for r in rows] == [
        "papaia-structured", "papaia-structured", "papaia-structured", "papaia-embed",
        "papaia-embed", "papaia-chat",
    ]
    text = outbox.read_text("utf-8")
    assert refused_marker not in text and key not in text and token not in text

    # The marker of the refused requests is nowhere in the gateway's database or log.
    dump = _run("docker", "exec", _container("litellm-db"), "pg_dump", "-U", "llmproxy",
                "-d", "litellm", "--data-only").stdout
    assert refused_marker not in dump
    files = _run("docker", "exec", _container("litellm-db"), "grep", "-rl", refused_marker,
                 "/var/lib/postgresql/data", check=False)
    assert files.returncode == 1 and files.stdout == "", files.stdout
    logs = _run("docker", "logs", _container("litellm"))
    assert refused_marker not in logs.stdout + logs.stderr


def test_the_workplace_is_refused_on_a_route_below_its_class_and_served_on_one_that_takes_it(
    gateway,
):
    """Fidonis/papaia#562 with the pinned image: papaia-work declares `professional_secret`
    for papaia-chat and names no class per request, so its key is judged
    as `professional_secret`. On the default routes (`internal`) every call is refused before
    the model; once the routes take the class (the operator's decision), the same key is
    answered. A request that names a lower class, as the workplace will, passes the
    `internal` route."""
    config_dir, repo_root = gateway["config_dir"], gateway["repo_root"]
    route_file = config_dir / "ai/litellm/model-routes.json"
    doc = json.loads(route_file.read_text("utf-8"))
    assert doc["routes"]["papaia-chat"] == "internal"
    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    aliases, classes = model_gateway.core_module_needs(REPO, "papaia-work")
    assert classes == {"papaia-chat": "professional_secret"}
    (config_dir / "infra" / "work").mkdir(parents=True, exist_ok=True)
    (config_dir / "infra" / "work" / ".env").write_text("WORK_LITELLM_API_KEY=\n", encoding="utf-8")
    assert model_gateway.ensure_module_key(
        config_dir, repo_root, "papaia-work", aliases, admin, need_classes=classes
    ) == "created"
    key = common.parse_env_file(config_dir / "infra" / "work" / ".env")["WORK_LITELLM_API_KEY"]
    marker = "WORKPLACE-" + secrets.token_hex(8)

    def chat(alias: str, headers: dict | None = None) -> dict:
        return _call(key, "POST", "/v1/chat/completions", {
            "model": alias, "messages": [{"role": "user", "content": f"hello {marker}"}],
        }, headers)

    # Below its class: refused at the gateway, nothing reaches the model.
    before = _recording()
    refused = chat("papaia-chat")
    assert refused["status"] == 403, refused
    assert refused["headers"]["x-papaia-error-code"] == "class_exceeded"
    assert _recording() == before, "a refused request reached the model"

    # A request that names the lower class of its conversation passes the `internal` route.
    assert chat("papaia-chat", {"x-papaia-data-class": "internal"})["status"] == 200

    # The routes take the class: the same key is answered without a header. Written in place,
    # because the test binds the single file into the container.
    doc["routes"]["papaia-chat"] = "professional_secret"
    route_file.write_text(json.dumps(doc), encoding="utf-8")
    deadline = time.monotonic() + 30
    while True:
        answered = chat("papaia-chat")
        if answered["status"] == 200 or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert answered["status"] == 200, answered
    assert len(_recording()) == len(before) + 2


def _further(name: str, **info) -> dict:
    """A model of the operator that the stand-in serves."""
    return {
        "model_name": name,
        "litellm_params": {"model": f"hosted_vllm/{name}", "api_base": "http://localai:8080/v1",
                           "api_key": "os.environ/LOCALAI_API_KEY"},
        "model_info": info,
    }


@pytest.mark.parametrize("gateway", [(
    _further("papaia-big", papaia_max_class="confidential"), _further("papaia-other"),
)], indirect=True)
def test_the_workplace_reaches_the_models_the_operator_names_and_no_other(gateway):
    """Fidonis/papaia#926 with the pinned image: the sync of `papaia-ctl start` puts the
    model named in WORK_EXTRA_MODELS on the key of the workplace. The workplace lists it
    and a conversation runs on it, up to the class of its route; a model that is not named
    is not listed and the gateway refuses it."""
    config_dir = gateway["config_dir"]
    root = common.parse_env_file(config_dir / ".env")
    common.write_env_file(
        config_dir / ".env", {**root, "COMPOSE_PROFILES": root["COMPOSE_PROFILES"] + ",work"}
    )
    env = config_dir / "infra" / "work" / ".env"
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text("WORK_LITELLM_API_KEY=\nWORK_EXTRA_MODELS=papaia-big\n", encoding="utf-8")
    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    changed, failed = model_gateway.sync(config_dir, REPO, admin)
    assert "papaia-work" in changed and not failed, (changed, failed)
    key = common.parse_env_file(env)["WORK_LITELLM_API_KEY"]

    status, body = _as_module(key, "GET", "/v1/models")
    assert status == 200, body
    assert sorted(m["id"] for m in json.loads(body)["data"]) == [
        "papaia-big", "papaia-chat", "papaia-embed"
    ]

    def chat(model: str, data_class: str | None = None) -> dict:
        return _call(key, "POST", "/v1/chat/completions",
                     {"model": model, "messages": [{"role": "user", "content": "hello"}]},
                     {"x-papaia-data-class": data_class} if data_class else None)

    assert chat("papaia-big", "confidential")["status"] == 200
    before = _recording()
    # Above the class of the route, and without a class (judged as the highest one).
    for data_class in ("special", None):
        refused = chat("papaia-big", data_class)
        assert refused["status"] == 403, refused
        assert refused["headers"]["x-papaia-error-code"] == "class_exceeded"
    assert chat("papaia-other", "public")["status"] == 403
    assert _recording() == before, "a refused request reached the model"


def test_the_class_guard_refuses_a_request_that_names_its_own_routing(gateway):
    """With the pinned image: the hook reads the body as the caller sent it, without what
    LiteLLM adds to the request afterwards."""
    config_dir, repo_root = gateway["config_dir"], gateway["repo_root"]
    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    aliases = ["papaia-chat", "papaia-embed", "papaia-structured"]
    need = dict.fromkeys(aliases, "internal")
    assert model_gateway.ensure_module_key(
        config_dir, repo_root, MODULE, aliases, admin, need_classes=need) == "created"
    key = common.parse_env_file(config_dir / "addons" / MODULE / ".env")["PAPAIA_MODEL_KEY"]
    doc = _call(gateway["master"], "POST", "/key/generate", {
        "key_alias": "module-settings", "models": aliases,
        "allowed_routes": list(model_gateway.MODULE_ROUTES),
        "metadata": {"papaia_need_classes": need},
        "router_settings": {"num_retries": 0, "timeout": 30},
    })
    assert doc["status"] == 200, doc
    with_settings = json.loads(doc["body"])["key"]

    chat = {"model": "papaia-chat", "messages": [{"role": "user", "content": "say pong"}]}
    for caller in (key, with_settings):
        status, body = _as_module(caller, "POST", "/v1/chat/completions", chat)
        assert status == 200, body
        status, body = _as_module(caller, "POST", "/v1/chat/completions",
                                  {**chat, "stream": True})
        assert status == 200, body

    before = _recording()
    chain = [{"papaia-chat": ["papaia-structured"]}]
    refused = [
        ("/v1/chat/completions", {**chat, **extra}) for extra in (
            {"fallbacks": ["papaia-structured"]},
            {"context_window_fallbacks": chain},
            {"content_policy_fallbacks": chain},
            {"context_window_fallback_dict": {"a": "b"}},
            {"router_settings_override": {"fallbacks": chain}},
            {"custom_llm_provider": "hosted_vllm"},
            {"specific_deployment": True},
            {"silent_model": "papaia-structured"},
            {"deployment_id": "papaia-structured"},
            {"model_id": "papaia-structured"},
            {"Model": "papaia-structured"},
            {"extra_body": {"Model": "papaia-structured"}},
            {"azure": True},
            {"prompt_id": "a-stored-prompt"},
            {"litellm_credential_name": "a-stored-credential"},
            {"backend": "another-engine"},
            {"api_key": "a-key-of-the-caller"},
            {"headers": {"Host": "elsewhere"}},
            {"extra_headers": {"Host": "elsewhere"}},
            {"provider_specific_header": {"custom_llm_provider": "vllm", "extra_headers": {}}},
        )
    ]
    # The query of a request names neither the model nor a routing field.
    refused += [(f"{path}?model=papaia-structured", chat)
                for path in ("/v1/chat/completions", "/chat/completions")]
    refused.append(("/v1/embeddings?model=papaia-structured",
                    {"model": "papaia-embed", "input": "x"}))
    refused.append(("/v1/embeddings", {"model": "papaia-embed", "input": "x",
                                       "fallbacks": ["papaia-chat"]}))
    for caller in (key, with_settings):
        for path, payload in refused:
            doc = _call(caller, "POST", path, payload)
            assert doc["status"] == 400, (payload, doc)
            assert doc["headers"].get("x-papaia-error-code") == "routing_field_refused", doc
    assert _recording() == before, "a refused request reached the model"

    outbox = config_dir / "audit" / "outbox" / "litellm.jsonl"
    rows = [json.loads(line) for line in outbox.read_text("utf-8").splitlines()]
    assert [r["error_code"] for r in rows] == ["routing_field_refused"] * 2 * len(refused)

    # The master key is not judged.
    doc = _call(gateway["master"], "POST", "/v1/chat/completions",
                {**chat, "fallbacks": ["papaia-structured"]})
    assert doc["status"] == 200, doc


@pytest.mark.parametrize("gateway", [True], indirect=True, ids=["work-and-voice"])
def test_the_workplace_dictates_and_has_an_answer_read_aloud(gateway):
    """Fidonis/papaia#956 with the pinned image: without LibreChat, the key of the workplace
    reaches the two speech routes while the profile voice is on."""
    config_dir = gateway["config_dir"]
    admin = model_gateway.connect(config_dir)
    model_gateway.wait_ready(admin, timeout=240)
    (config_dir / "infra" / "work").mkdir(parents=True, exist_ok=True)
    env = config_dir / "infra" / "work" / ".env"
    env.write_text("WORK_LITELLM_API_KEY=\n", encoding="utf-8")
    assert model_gateway.sync(config_dir, REPO, admin)[1] == []
    values = common.parse_env_file(env)
    key = values["WORK_LITELLM_API_KEY"]
    hear, say = values["WORK_VOICE_STT_MODEL"], values["WORK_VOICE_TTS_MODEL"]
    recorded, typed = "AUDIO-" + MARKER, "TYPED-" + MARKER
    voice = {"model": say, "input": typed, "voice": "Karlsson.wav", "response_format": "mp3"}
    top = {"x-papaia-data-class": "professional_secret"}

    def transcribe(headers: dict) -> dict:
        return _call(key, "POST", "/v1/audio/transcriptions", {"model": hear}, headers,
                     upload=recorded)

    for extra in ({"Model": "another-model"}, {"deployment_id": "another-model"}):
        refused = _call(key, "POST", "/v1/audio/transcriptions", {"model": hear, **extra}, top,
                        upload=recorded)
        assert refused["status"] == 400, (extra, refused)
        assert refused["headers"].get("x-papaia-error-code") == "routing_field_refused"
    assert _recording("speech") == [], "a refused request reached an engine"

    heard = transcribe(top)
    assert heard["status"] == 200, heard
    assert json.loads(heard["body"])["text"] == "HEARD-" + MARKER
    spoken = _call(key, "POST", "/v1/audio/speech", voice, top)
    assert (spoken["status"], spoken["body"]) == (200, "SPOKEN-" + MARKER), spoken
    paths = [(r["path"], recorded in r["body"], typed in r["body"]) for r in _recording("speech")]
    assert paths == [("/v1/audio/transcriptions", True, False),
                     ("/v1/audio/speech", False, True)]

    # Above the class of a route: refused at the gateway, nothing reaches the engine. The
    # route file is written in place, because the test binds the single file.
    route_file = config_dir / "ai/litellm/model-routes.json"
    doc = json.loads(route_file.read_text("utf-8"))
    doc["routes"][hear] = doc["routes"][say] = "internal"
    route_file.write_text(json.dumps(doc), encoding="utf-8")
    deadline = time.monotonic() + 30
    while True:
        refused = transcribe(top)
        if refused["status"] == 403 or time.monotonic() > deadline:
            break
        time.sleep(1)
    before = _recording("speech")
    for refused in (transcribe(top), _call(key, "POST", "/v1/audio/speech", voice, top)):
        assert refused["status"] == 403, refused
        assert refused["headers"]["x-papaia-error-code"] == "class_exceeded"
    assert _recording("speech") == before, "a refused request reached an engine"

    # The gateway writes its spend rows in batches: wait for those of the answered calls,
    # so the dump below holds them.
    deadline = time.monotonic() + 120
    while True:
        counted = _psql('select count(*) from "LiteLLM_SpendLogs" '
                        "where model_group in ('voice-stt', 'voice-tts')")
        if int(counted) >= 2 or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert int(counted) >= 2, counted
    logs = _run("docker", "logs", _container("litellm"))
    dump = _run("docker", "exec", _container("litellm-db"), "pg_dump", "-U", "llmproxy",
                "-d", "litellm", "--column-inserts").stdout
    for text in (recorded, typed, "HEARD-" + MARKER, "SPOKEN-" + MARKER):
        assert text not in logs.stdout + logs.stderr, text
        assert text not in dump, text


def test_only_administrators_make_personal_keys(gateway):
    """key_generation_settings of the shipped configuration: a person without the
    administrator role makes no key, administrators and the master key do."""
    admin = model_gateway.connect(gateway["config_dir"])
    model_gateway.wait_ready(admin, timeout=240)
    master = gateway["master"]
    made = {}
    for role in ("internal_user", "proxy_admin"):
        status, body = _as_module(master, "POST", "/user/new",
                                  {"user_id": f"someone-{role}", "user_role": role})
        assert status == 200, body
        made[role] = json.loads(body)["key"]

    status, body = _as_module(made["internal_user"], "POST", "/key/generate", {})

    assert status != 200 and "restricted by admin" in body, (status, body)
    for key in (made["proxy_admin"], master):
        status, body = _as_module(key, "POST", "/key/generate", {})
        assert status == 200, body
    # The key the person holds keeps working.
    status, body = _as_module(made["internal_user"], "GET", "/key/info")
    assert status == 200, body


def test_the_admin_ui_cannot_turn_on_the_new_chat_and_artifacts(gateway):
    """The shipped configuration keeps LiteLLM's new chat and artifacts off: what an
    administrator saves in the Admin UI has no effect, also after a restart."""
    admin = model_gateway.connect(gateway["config_dir"])
    model_gateway.wait_ready(admin, timeout=240)
    master = gateway["master"]

    def assert_off() -> None:
        status, body = _as_module(master, "GET", "/v1/litellm-chat/conversations")
        assert status == 404, (status, body)
        status, body = _as_module(master, "GET", "/artifact/list")
        assert status == 404 and "artifacts_disabled_by_config" in body, (status, body)
        status, body = _as_module(master, "GET", "/get/ui_settings")
        assert status == 200, body
        values = json.loads(body)["values"]
        assert values["enable_new_chat_ui"] is False, values
        assert values["artifacts_enabled"] is False, values

    assert_off()
    # One request each: LiteLLM refuses a body with a refused setting as a whole.
    status, body = _as_module(master, "PATCH", "/update/ui_settings", {"artifacts_enabled": True})
    assert status == 400 and "set in the config file" in body, (status, body)
    status, body = _as_module(master, "PATCH", "/update/ui_settings", {"enable_new_chat_ui": True})
    assert status == 200, (status, body)
    # Saved, and still without effect.
    saved = _psql('SELECT ui_settings::text FROM "LiteLLM_UISettings"').replace("\\", "")
    assert '"enable_new_chat_ui": true' in saved, saved
    assert_off()

    _run(*gateway["compose"], "restart", "litellm")
    model_gateway.wait_ready(admin, timeout=240)
    assert_off()


_PRICED = """\
models:
  - name: priced-chat
    url: http://localai:8080/v1
    key: LOCALAI_API_KEY
    price: {input: 2, output: 10}
"""


@pytest.mark.parametrize("gateway", [_PRICED], indirect=True, ids=["priced"])
def test_a_request_costs_what_its_tokens_cost_at_the_price(gateway):
    model_gateway.wait_ready(model_gateway.connect(gateway["config_dir"]), timeout=240)
    doc = _call(gateway["master"], "POST", "/v1/chat/completions", {
        "model": "priced-chat", "messages": [{"role": "user", "content": "say pong"}]})
    assert doc["status"] == 200, doc
    # What LiteLLM records (written in batches): the stand-in counts 3 tokens in and 1 out,
    # at 2 and 10 per million.
    deadline = time.monotonic() + 120
    spend: list[str] = []
    while not spend and time.monotonic() < deadline:
        time.sleep(3)
        spend = _psql('select spend from "LiteLLM_SpendLogs" where spend > 0').splitlines()
    assert [float(value) for value in spend] == [pytest.approx(16e-6)], spend

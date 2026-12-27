"""agentgateway as the model gateway of a new installation, as it runs: the services of its
compose file with the pinned images, a real first `setup` and a stand-in for the model
engine.

Needs Docker; skipped without it. It proves that the consumers reach agentgateway under both
names of the gateway with the key `render` makes for the chat, that LiteLLM's master key
opens embeddings and nothing else while an add-on holds it, that `doctor`'s questions are
answered from beside the gateway, and that the public address takes a key of the operator's
and neither the master key nor the chat's, with the administration UI behind its sign-in on
the same port.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import live_names
import pytest
import yaml
from install_helpers import Installation, run_cli
from test_agentgateway_access import KEY_SET
from test_gateway_default import FLAGS, MODELS, _addon_holding, _serve_models

from lib import agentgateway, agentgateway_access, common, doctor, model_file, model_gateway

pytestmark = pytest.mark.skipif(
    shutil.which("docker") is None
    or subprocess.run(["docker", "info"], capture_output=True).returncode != 0,
    reason="Docker is not available",
)

PROJECT = live_names.project("gateway-default", "PAPAIA_GATEWAY_DEFAULT_TEST_PROJECT")
# Every name Compose could take from an env file, so that nothing lands in a stack that
# runs on the same host.
NAMES = {"COMPOSE_PROJECT_NAME": PROJECT, "DOCKER_NETWORK": f"{PROJECT}-net",
         "PAPAIA_PROJECT": PROJECT}
SUBNET = live_names.subnet("PAPAIA_GATEWAY_DEFAULT_TEST_SUBNET")
# `localai` is the stand-in: the models of the test are declared at its address.
SERVICES = ("agentgateway", "agentgateway-db", "agentgateway-db-maintenance", "model-guard",
            "localai")
PY = ("python:3.12.16-alpine3.24"
      "@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89")

_UPSTREAM = r'''
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.endswith("/embeddings"):
            answer = {"object": "list", "model": "stand-in", "usage": {
                "prompt_tokens": 1, "total_tokens": 1},
                "data": [{"object": "embedding", "index": 0, "embedding": [0.0, 1.0]}]}
        else:
            answer = {"id": "x", "object": "chat.completion", "created": 1, "model": "stand-in",
                      "choices": [{"index": 0, "finish_reason": "stop", "message": {
                          "role": "assistant", "content": "yes"}}],
                      "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
        raw = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''

# One request from a container on papaia-net; the key and the body come on standard input.
# A request without a body is a GET, and no redirect is followed.
_ASK = r'''
import json, sys, urllib.error, urllib.request
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
q = json.load(sys.stdin)
headers = dict(q["headers"])
if q["key"]:
    headers["Authorization"] = "Bearer " + q["key"]
data = None if q["body"] is None else q["body"].encode()
request = urllib.request.Request(q["url"], data=data, headers=headers)
try:
    answer = urllib.request.build_opener(Stay).open(request, timeout=30)
except urllib.error.HTTPError as err:
    answer = err
print(json.dumps({"status": answer.status, "body": answer.read().decode(errors="replace"),
                  "headers": {k.lower(): v for k, v in answer.headers.items()}}))
'''


def _docker(*args: str, stdin: str | None = None, check: bool = True) -> str:
    env = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"} | NAMES
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                          timeout=600, env=env)
    if check and done.returncode:
        raise AssertionError(f"docker {' '.join(args[:4])}: {done.stderr[-2000:]}")
    return done.stdout


class Stack:
    def __init__(self, inst: Installation, folder: Path):
        self.inst = inst
        self.folder = folder
        (folder / "upstream.py").write_text(_UPSTREAM, encoding="utf-8")
        override = {
            "services": {
                "localai": {
                    "image": PY, "command": ["python", "/srv/upstream.py"],
                    "volumes": [f"{folder / 'upstream.py'}:/srv/upstream.py:ro"],
                    "networks": ["papaia-net"],
                },
            },
            "networks": {
                "papaia-net": {"ipam": {"config": [{"subnet": str(SUBNET)}]}},
                "papaia-audit-ingest-net": {"internal": True},
            },
        }
        (folder / "test.yml").write_text(yaml.safe_dump(override), encoding="utf-8")
        (folder / "test.env").write_text(
            f"PAPAIA_CONFIG_DIR={inst.config}\nUID={os.getuid()}\nGID={os.getgid()}\n"
            + "".join(f"{key}={value}\n" for key, value in NAMES.items()),
            encoding="utf-8")
        self.compose = [
            "compose", "-p", PROJECT,
            "-f", str(inst.repo / "src" / "ai" / "agentgateway" / "docker-compose.yml"),
            "-f", str(self._gateway_override()),
            "-f", str(folder / "test.yml"),
            "--env-file", str(folder / "test.env"), "--profile", "agentgateway",
        ]

    def _gateway_override(self) -> Path:
        """The override `render` writes, without the consumer services this stack leaves
        out: the names and the keys of the gateway are the installation's own."""
        document = yaml.safe_load(
            (self.inst.config / agentgateway.OVERRIDE).read_text("utf-8"))
        aliases = document["services"]["agentgateway"]["networks"]["papaia-net"]["aliases"]
        assert sorted(aliases) == ["litellm", "model-gateway"], aliases
        document["services"] = {name: body for name, body in document["services"].items()
                                if name in SERVICES}
        path = self.folder / "gateway.yml"
        path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
        path.chmod(0o600)
        return path

    def check_isolated(self) -> None:
        """Before anything starts: every name Compose resolves belongs to this run alone."""
        resolved = json.loads(_docker(*self.compose, "config", "--format", "json"))
        assert resolved["name"] == PROJECT, resolved["name"]
        named = [body.get("name", "") for kind in ("networks", "volumes")
                 for body in (resolved.get(kind) or {}).values()]
        assert named and all(name.startswith(PROJECT) for name in named), named
        fixed = [name for name, body in resolved["services"].items() if "container_name" in body]
        assert not fixed, fixed
        taken = [*_docker("ps", "-a", "--format", "{{.Names}}").split(),
                 *_docker("network", "ls", "--format", "{{.Name}}").split(),
                 *_docker("volume", "ls", "-q").split()]
        assert not [name for name in taken if name.startswith(PROJECT)], taken

    def up(self) -> None:
        _docker(*self.compose, "up", "-d", *SERVICES)

    def down(self) -> None:
        _docker(*self.compose, "down", "-v", "--remove-orphans", check=False)

    def container(self, service: str) -> str:
        return f"{PROJECT}-{service}-1"

    def request(self, url: str, key: str | None, body: str | None,
                headers: dict[str, str]) -> dict:
        question = {"url": url, "key": key, "body": body, "headers": headers}
        return json.loads(_docker("exec", "-i", self.container("localai"), "python", "-I",
                                  "-c", _ASK, stdin=json.dumps(question)))

    def ask(self, name: str, path: str, key: str, body: str,
            content_type: str = "application/json") -> tuple[int, str]:
        said = self.request(f"http://{name}:4000{path}", key, body,
                            {"Content-Type": content_type})
        return said["status"], said["body"]

    def outside(self, path: str, key: str | None, body: str | None = None,
                **headers: str) -> dict:
        """A request on the port the reverse proxy and direct port access reach."""
        return self.request(f"http://agentgateway:15002{path}", key, body,
                            {"Content-Type": "application/json"} | headers)

    def probe(self) -> dict:
        """The question of `doctor model_gateway` and `model_ready`, asked as it asks."""
        script = doctor._AGENTGATEWAY_PROBE.replace("MODEL_TIMEOUT", "30")
        return json.loads(_docker("exec", self.container("model-guard"), "python", "-I", "-c",
                                  script, "papaia-chat"))


def _chat(model: str) -> str:
    return json.dumps({"model": model, "messages": [{"role": "user", "content": "hello"}]})


def _embed() -> str:
    return json.dumps({"model": "team-embedding", "input": "hello"})


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Stack:
    folder = tmp_path_factory.mktemp("gateway-default")
    flags = (*FLAGS, *MODELS, "--enable-rag=true")
    inst = Installation(folder, list(flags))
    inst.setup(*flags)
    common.write_env_file(inst.config / ".env", NAMES)
    common.write_env_file(inst.repo / "src" / ".env", NAMES)
    _serve_models(inst)
    own = inst.config / model_file.KEYS_FILE
    own.parent.mkdir(parents=True, exist_ok=True)
    own.write_text("keys:\n  - name: tool\n    models: [team-embedding]\n    class: public\n",
                   encoding="utf-8")
    # The signing keys of a realm, so that the UI is on: no Keycloak is asked here.
    agentgateway_access.write_keys(inst.config, KEY_SET)
    run_cli(inst.repo, inst.config, "render")
    # An add-on that holds the master key, registered after the render: it has settings only.
    _addon_holding(inst, "store", model_gateway.master_key(inst.config))
    agentgateway.render(inst.config, inst.repo)
    running = Stack(inst, folder)
    # Outside the `try`: `down -v` must not run for names that are not this run's own.
    running.check_isolated()
    try:
        running.up()
        _wait(running)
        yield running
    finally:
        running.down()


def _wait(stack: Stack) -> None:
    said: object = None
    for _ in range(90):
        try:
            said = stack.probe()
            if said.get("ready") == 200:
                return
        except AssertionError as err:
            said = err
        time.sleep(2)
    raise AssertionError(f"the gateway is not ready: {said}")


def _key(stack: Stack) -> str:
    return (stack.inst.config / agentgateway.CHAT_KEY_FILE).read_text("utf-8").strip()


@pytest.mark.parametrize("name", ["model-gateway", "litellm"])
def test_the_chats_own_key_is_answered_under_both_names(stack, name):
    status, text = stack.ask(name, "/v1/chat/completions", _key(stack), _chat("papaia-chat"))

    assert status == 200, text
    assert json.loads(text)["choices"][0]["message"]["content"] == "yes"


def test_the_shared_key_embeds_and_asks_no_chat_model(stack):
    master = model_gateway.master_key(stack.inst.config)

    status, text = stack.ask("litellm", "/v1/embeddings", master, _embed())
    assert status == 200, text

    for model in ("papaia-chat", "team-chat", "team-embedding"):
        status, text = stack.ask("litellm", "/v1/chat/completions", master, _chat(model))
        assert status == 403 and "route_refused" in text, (model, status, text)
    form = ('--x\r\nContent-Disposition: form-data; name="model"\r\n\r\n'
            "team-embedding\r\n--x--\r\n")
    status, text = stack.ask("litellm", "/v1/audio/transcriptions", master, form,
                             "multipart/form-data; boundary=x")
    assert status == 403 and "route_refused" in text, (status, text)


def test_doctor_is_answered_by_the_default_model(stack):
    said = stack.probe()

    assert (said["ready"], said["model"]) == (200, 200), said


def test_the_public_address_takes_the_key_of_a_tool(stack):
    tool = (stack.inst.config / agentgateway.OWN_KEYS_DIR / "tool").read_text("utf-8").strip()

    said = stack.outside("/v1/embeddings", tool, _embed())

    assert said["status"] == 200, said
    # For the proxy in front: a streamed answer is passed on as it arrives.
    assert said["headers"]["x-accel-buffering"] == "no", said["headers"]
    listed = stack.outside("/v1/models", tool)
    assert listed["status"] == 200, listed
    assert [m["id"] for m in json.loads(listed["body"])["data"]] == ["team-embedding"]
    assert stack.outside("/v1/embeddings", None, _embed())["status"] == 401


def test_the_public_address_refuses_the_keys_for_callers_inside(stack):
    """Also with the mark of the listener inside, which the gateway replaces."""
    master = model_gateway.master_key(stack.inst.config)
    for key in (master, _key(stack)):
        for headers in ({}, {"x-papaia-entry": "internal"}):
            said = stack.outside("/v1/embeddings", key, _embed(), **headers)
            assert said["status"] == 403 and "route_refused" in said["body"], said
    # The control: the same key and request inside.
    assert stack.ask("litellm", "/v1/embeddings", master, _embed())[0] == 200


@pytest.mark.parametrize("headers", [{"X-Forwarded-For": "203.0.113.9"},
                                     {"X-Forwarded-Proto": "https"},
                                     {"Forwarded": "for=203.0.113.9"},
                                     {"Host": "litellm.example.org"}])
def test_a_proxy_that_still_forwards_to_litellm_is_outside(stack, headers):
    """A forward to `litellm:4000` reaches the listener inside, by the name agentgateway
    keeps: what a proxy passes on counts as public there."""
    said = stack.request("http://litellm:4000/v1/embeddings",
                         model_gateway.master_key(stack.inst.config), _embed(),
                         {"Content-Type": "application/json"} | headers)
    assert said["status"] == 403 and "route_refused" in said["body"], said

    said = stack.request("http://model-gateway:4000/v1/chat/completions", _key(stack),
                         _chat("papaia-chat"), {"Content-Type": "application/json"} | headers)
    assert said["status"] == 403 and "route_refused" in said["body"], said

    # A key that is judged by class is answered there as on the public address.
    tool = (stack.inst.config / agentgateway.OWN_KEYS_DIR / "tool").read_text("utf-8").strip()
    said = stack.request("http://litellm:4000/v1/embeddings", tool, _embed(),
                         {"Content-Type": "application/json"} | headers)
    assert said["status"] == 200, said


def test_the_ui_stays_behind_the_sign_in_on_the_public_port(stack):
    tool = (stack.inst.config / agentgateway.OWN_KEYS_DIR / "tool").read_text("utf-8").strip()
    for path in ("/", "/ui", "/api/config", "/api/logs/search"):
        for key in (None, tool):
            said = stack.outside(path, key)
            assert said["status"] == 302, (path, said["status"])
            assert said["headers"]["location"].startswith("/ui/login"), said["headers"]


def test_the_shared_key_is_refused_once_no_addon_holds_it(stack):
    master = model_gateway.master_key(stack.inst.config)
    _addon_holding(stack.inst, "store", "sk-another-value")
    agentgateway.render(stack.inst.config, stack.inst.repo)

    # The gateway and model-guard read their replaced files again.
    for _ in range(60):
        status, text = stack.ask("litellm", "/v1/embeddings", master, _embed())
        if status != 200:
            break
        time.sleep(1)
    assert status in (401, 403), (status, text)

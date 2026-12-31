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

import base64
import json
import os
import shutil
import subprocess
import time
import urllib.parse
from pathlib import Path

import live_names
import pytest
import yaml
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from install_helpers import Installation, run_cli
from test_gateway_default import FLAGS, MODELS, _addon_holding, _serve_models

from lib import (
    agentgateway,
    agentgateway_access,
    common,
    deployment,
    doctor,
    model_file,
    model_gateway,
)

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

# The model engine, and the token endpoint of the realm: `/_token` sets what it answers. A
# GET answers with every request target a model call arrived with.
_UPSTREAM = r'''
import http.server, json
TOKEN, SEEN = {}, []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send(SEEN)
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/_token":
            TOKEN.update(json.loads(raw))
            return self.send({})
        if self.path == "/token":
            return self.send(TOKEN)
        SEEN.append(self.path)
        if self.path.split("?")[0].endswith("/embeddings"):
            answer = {"object": "list", "model": "stand-in", "usage": {
                "prompt_tokens": 1, "total_tokens": 1},
                "data": [{"object": "embedding", "index": 0, "embedding": [0.0, 1.0]}]}
        elif self.path.split("?")[0].endswith("/audio/transcriptions"):
            answer = {"text": "heard"}
        else:
            answer = {"id": "x", "object": "chat.completion", "created": 1, "model": "stand-in",
                      "choices": [{"index": 0, "finish_reason": "stop", "message": {
                          "role": "assistant", "content": "yes"}}],
                      "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
        self.send(answer)
    def send(self, answer):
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
                  "headers": {k.lower(): v for k, v in answer.headers.items()},
                  "cookies": answer.headers.get_all("set-cookie") or []}))
'''


def _docker(*args: str, stdin: str | None = None, check: bool = True) -> str:
    env = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"} | NAMES
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                          timeout=600, env=env)
    if check and done.returncode:
        raise AssertionError(f"docker {' '.join(args[:4])}: {done.stderr[-2000:]}")
    return done.stdout


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Realm:
    """The signing key of a realm, and the ID tokens it makes."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
            "n": _b64(numbers.n.to_bytes(256, "big")),
            "e": _b64(numbers.e.to_bytes(3, "big"))}]}

    def token(self, claims: dict) -> str:
        head = {"alg": "RS256", "typ": "JWT", "kid": "test"}
        signed = ".".join(_b64(json.dumps(part).encode()) for part in (head, claims))
        signature = self.key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signed}.{_b64(signature)}"


class Stack:
    def __init__(self, inst: Installation, folder: Path, realm: Realm):
        self.inst = inst
        self.folder = folder
        self.realm = realm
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


HEAR = "team-hearing"
# Synthetic keys of two add-ons that name the same model: one declares the transcription.
ADDON_KEYS = {"hears": "sk-hears-0123456789abcdefghij", "names": "sk-names-0123456789abcdefghij"}


def _addons_naming_the_speech_model(inst: Installation) -> None:
    deployed = deployment.load(inst.config)
    for name, key in ADDON_KEYS.items():
        folder = inst.workspace / "addons" / name
        folder.mkdir(parents=True)
        need = {"alias": HEAR, "max_class": "internal", "min_context": 1024,
                "features": ["transcription" if name == "hears" else "chat"]}
        (folder / "papaia-app.yaml").write_text(yaml.safe_dump(
            {"name": name, "version": "0.1.0", "requires": {"addon_api": [7]},
             "exposes": [{"id": f"{name}.x", "models": {"needs": [need]}}]}), encoding="utf-8")
        deployed["addons"].append({"name": name, "path": str(folder), "active": True})
        env = inst.config / "addons" / name / ".env"
        env.parent.mkdir(parents=True, exist_ok=True)
        env.write_text(f"PAPAIA_MODEL_KEY={key}\n", encoding="utf-8")
    deployment.save(inst.config, deployed)


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Stack:
    folder = tmp_path_factory.mktemp("gateway-default")
    flags = (*FLAGS, *MODELS, "--enable-rag=true")
    inst = Installation(folder, list(flags))
    inst.setup(*flags)
    common.write_env_file(inst.config / ".env", NAMES)
    common.write_env_file(inst.repo / "src" / ".env", NAMES)
    _serve_models(inst)
    with (inst.config / model_file.MODELS_FILE).open("a", encoding="utf-8") as models:
        models.write(f"  - name: {HEAR}\n    url: http://localai:8080/v1\n"
                     "    key: LOCALAI_API_KEY\n    type: transcription\n")
    own = inst.config / model_file.KEYS_FILE
    own.parent.mkdir(parents=True, exist_ok=True)
    own.write_text("keys:\n  - name: tool\n    models: [team-embedding]\n    class: public\n",
                   encoding="utf-8")
    # The signing keys of a realm, so that the UI is on, and the stand-in as its token
    # endpoint: no Keycloak is asked here.
    realm = Realm()
    agentgateway_access.write_keys(inst.config, realm.jwks)
    common.write_env_file(inst.config / ".env",
                          {"OIDC_TOKEN_URL": "http://localai:8080/token"})
    run_cli(inst.repo, inst.config, "render")
    # An add-on that holds the master key, registered after the render: it has settings only.
    _addon_holding(inst, "store", model_gateway.master_key(inst.config))
    _addons_naming_the_speech_model(inst)
    agentgateway.render(inst.config, inst.repo)
    running = Stack(inst, folder, realm)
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


def test_an_add_on_transcribes_with_its_declaration_only(stack):
    """The body is what a client sends: httpx, with a file part."""
    def ask(key: str, model: str, path: str = "/v1/audio/transcriptions") -> tuple[int, str]:
        form = (f'--x\r\nContent-Disposition: form-data; name="model"\r\n\r\n{model}\r\n'
                '--x\r\nContent-Disposition: form-data; name="file"; filename="voice.ogg"\r\n'
                "Content-Type: audio/ogg\r\n\r\nOggS\r\n--x--\r\n")
        return stack.ask("model-gateway", path, key, form, "multipart/form-data; boundary=x")

    for path in ("/v1/audio/transcriptions", "/audio/transcriptions"):
        status, text = ask(ADDON_KEYS["hears"], HEAR, path)
        assert status == 200 and json.loads(text)["text"] == "heard", (path, status, text)
        status, text = ask(ADDON_KEYS["names"], HEAR, path)
        assert status == 403 and "route_refused" in text, (path, status, text)
    # No other model, and no speech output.
    assert ask(ADDON_KEYS["hears"], "papaia-chat")[0] in (400, 403)
    status, text = stack.ask("model-gateway", "/v1/audio/speech", ADDON_KEYS["hears"],
                             json.dumps({"model": HEAR, "input": "x", "voice": "y"}))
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


def test_the_sign_in_of_the_ui_completes(stack):
    """The callback brings `code` and `state` in its query, and the listener takes model
    calls too: the query has to reach the sign-in."""
    begun = stack.outside("/api/auth/login", None)
    assert begun["status"] == 302, begun
    asked = dict(urllib.parse.parse_qsl(
        urllib.parse.urlsplit(begun["headers"]["location"]).query))
    env = common.parse_env_file(stack.inst.config / ".env")
    now = int(time.time())
    claims = {"iss": env["OIDC_ISSUER"], "aud": "agentgateway", "azp": "agentgateway",
              "sub": "someone", "nonce": asked["nonce"], "iat": now, "exp": now + 300,
              "roles": ["agentgateway-admin"]}
    stack.request("http://localai:8080/_token", None, json.dumps(
        {"access_token": "unused", "token_type": "Bearer", "expires_in": 300,
         "id_token": stack.realm.token(claims)}), {"Content-Type": "application/json"})
    cookie = "; ".join(c.split(";")[0] for c in begun["cookies"])

    back = stack.outside(
        "/api/auth/callback?" + urllib.parse.urlencode({"code": "c", "state": asked["state"]}),
        None, Cookie=cookie)

    assert back["status"] == 302, back
    assert not back["headers"]["location"].startswith("/ui/login"), back["headers"]
    session = "; ".join(c.split(";")[0] for c in back["cookies"] if "Max-Age=0" not in c)
    said = stack.outside("/api/runtime?detail=1", None, Cookie=session)
    assert said["status"] == 200, said
    assert json.loads(said["body"])["user"]["subject"] == "someone", said
    assert stack.outside("/api/runtime", None)["status"] == 302


def test_a_query_of_a_model_call_reaches_no_provider(stack):
    tool = (stack.inst.config / agentgateway.OWN_KEYS_DIR / "tool").read_text("utf-8").strip()

    for path in ("/v1/embeddings?api-version=1", "/embeddings?api-version=1"):
        said = stack.outside(path, tool, _embed())
        assert said["status"] == 200, (path, said)
    status, text = stack.ask("litellm", "/embeddings?api-version=1", tool, _embed())
    assert status == 200, text

    seen = json.loads(stack.request("http://localai:8080/", None, None, {})["body"])
    assert seen and not [target for target in seen if "?" in target], seen


def test_a_proxy_header_counts_as_outside_whatever_its_value(stack):
    """The gateway's own expression does not see a value that is not UTF-8."""
    master = model_gateway.master_key(stack.inst.config)
    taken = []
    for name in agentgateway_access.PROXY_HEADERS:
        for value in ("203.0.113.9", "\xff", ""):
            said = stack.request("http://litellm:4000/v1/embeddings", master, _embed(),
                                 {"Content-Type": "application/json", name: value})
            if said["status"] != 403 or "route_refused" not in said["body"]:
                taken.append((name, value, said["status"]))
    assert not taken
    # The control: the same request without any of them.
    assert stack.ask("litellm", "/v1/embeddings", master, _embed())[0] == 200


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


def _loaded(config: Path, stack: Stack, wait: int) -> bool | None:
    question = agentgateway.loaded_question(config, wait)
    assert question is not None
    return agentgateway.loaded_answer(
        _docker("exec", stack.container("model-guard"), *question))


def test_the_gateway_says_which_version_of_its_file_it_runs(stack, tmp_path, monkeypatch, capsys):
    """Against the pinned image: a changed file is loaded by the gateway itself, and a file it
    has not loaded, as on a drive that reports no change, gets it restarted."""
    config, repo = stack.inst.config, stack.inst.repo
    agentgateway.render(config, repo)
    assert _loaded(config, stack, 60) is True

    # The gateway's own file stays as it is: the one asked about is another folder's.
    other = tmp_path / "other"
    for rel in (Path(".env"), agentgateway.CONFIG_FILE):
        (other / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(config / rel, other / rel)
    probe_key = (config / agentgateway.PROBE_KEY_FILE).read_text("ascii").strip()
    path = other / agentgateway.CONFIG_FILE
    digest = agentgateway._LOADED_RE.findall(path.read_text("utf-8"))[0]
    path.write_text(agentgateway._with_version(
        "# another version\n" + path.read_text("utf-8").replace(
            digest, agentgateway._NO_DIGEST), probe_key), encoding="utf-8")
    assert _loaded(other, stack, 0) is False

    monkeypatch.setattr(agentgateway, "SETTLE_SECONDS", 2)
    monkeypatch.setattr(agentgateway, "RESTART_SECONDS", 30)
    started = _docker("inspect", "-f", "{{.State.StartedAt}}", stack.container("agentgateway"))
    assert agentgateway.take_effect(config) is None
    assert started == _docker(
        "inspect", "-f", "{{.State.StartedAt}}", stack.container("agentgateway"))

    left = agentgateway.take_effect(other)
    said = capsys.readouterr().err
    assert "it is restarted" in said, (left, said)
    assert "does not answer with its new configuration" in (left or ""), left
    assert started != _docker(
        "inspect", "-f", "{{.State.StartedAt}}", stack.container("agentgateway"))
    _wait(stack)
    assert _loaded(config, stack, 60) is True


def test_a_file_the_gateway_refuses_does_not_get_it_restarted(stack, monkeypatch):
    config, repo = stack.inst.config, stack.inst.repo
    probe_key = (config / agentgateway.PROBE_KEY_FILE).read_text("ascii").strip()
    path = config / agentgateway.CONFIG_FILE
    good = path.read_text("utf-8")
    digest = agentgateway._LOADED_RE.findall(good)[0]
    started = _docker("inspect", "-f", "{{.State.StartedAt}}", stack.container("agentgateway"))
    monkeypatch.setattr(agentgateway, "SETTLE_SECONDS", 5)
    try:
        path.write_text(agentgateway._with_version(
            good.replace(digest, agentgateway._NO_DIGEST) + "binds: 5\n", probe_key),
            encoding="utf-8")
        assert "refuses its new configuration" in (agentgateway.take_effect(config) or "")
    finally:
        agentgateway.render(config, repo)
    assert started == _docker(
        "inspect", "-f", "{{.State.StartedAt}}", stack.container("agentgateway"))
    assert _loaded(config, stack, 60) is True

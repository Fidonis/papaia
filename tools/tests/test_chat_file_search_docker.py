"""The chat's file search with real containers: the chat, the RAG API and the gateway agree.

The pinned RAG API and its database start with the environment the shipped Compose file
gives them, on a network without a way out. A small server stands in for the model gateway
under its service name, answers embedding calls and records what it receives. The pinned
chat image runs its web server with the shipped environment, librechat.yaml and database,
but without search index and identity provider. It uploads and searches a document with
its own functions, and a person uploads and deletes one over the routes of the web server:

* the upload succeeds, the search of the same person returns the chunk that holds the
  searched words, and the search of another person returns nothing;
* the gateway received every call, at `/v1/embeddings`, with the key of the chat and the
  text of the chunks (no token ids);
* the log of the RAG API names no other address;
* the RAG API answers calls with a token of the chat only, and its health check without one;
* a person deletes a file of the file search: the file, its record in the chat's database
  and its text sections in the database of the RAG API are gone, those of another person
  stay, and that person's file cannot be deleted by somebody else.

So an image update fails here when the RAG API reads the address from another variable or
fetches something from outside before it embeds, and when chat and RAG API no longer agree
on the token. Which variable each service reads the address from is listed in
test_model_addresses.py.

Needs Docker; skipped without it. The Compose project and the address range can be set with
PAPAIA_CHAT_FILE_SEARCH_TEST_PROJECT and PAPAIA_CHAT_FILE_SEARCH_TEST_SUBNET so the test
does not collide with other stacks on the same host. Nothing is published on the host.
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import live_names
import pytest
import yaml

from lib import common, gateway_address

REPO = Path(__file__).resolve().parents[2]
CHAT = REPO / "src" / "ai" / "librechat"
PROJECT = live_names.project("chat-file-search-test", "PAPAIA_CHAT_FILE_SEARCH_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_CHAT_FILE_SEARCH_TEST_SUBNET")
CHAT_SERVICE = "librechat"
RAG_API = "librechat-ragapi"
DATABASE = "librechat-vectordb"
CHAT_DATABASE = "librechat-mongodb"
GATEWAY = "litellm"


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

# Stands in for the gateway: a vector counts the words of a text, so a search finds the
# chunk that shares its words. Every request is recorded in /tmp/recording.jsonl.
_GATEWAY = r"""
import hashlib, http.server, json, math, re

SIZE = 768


def vector(text):
    counts = [0.0] * SIZE
    for word in re.findall(r"\w+", str(text).lower()):
        counts[int(hashlib.sha256(word.encode()).hexdigest(), 16) % SIZE] += 1.0
    length = math.sqrt(sum(x * x for x in counts)) or 1.0
    return [x / length for x in counts]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        with open("/tmp/recording.jsonl", "a") as out:
            out.write(json.dumps({"path": self.path, "body": body,
                                  "authorization": self.headers.get("Authorization")}) + "\n")
        data = [{"object": "embedding", "index": i, "embedding": vector(text)}
                for i, text in enumerate(body["input"])]
        answer = json.dumps({"object": "list", "model": body["model"], "data": data,
                             "usage": {"prompt_tokens": 1, "total_tokens": 1}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 4000), Handler).serve_forever()
"""

# Runs in the chat's container: the upload and the search tool of LibreChat itself.
_CHAT_CLIENT = r"""
const fs = require("fs");
require("/app/node_modules/module-alias")({ base: "/app/api" });
const { uploadVectors } = require("/app/api/server/services/Files/VectorDB/crud");
const { createFileSearchTool } = require("/app/api/app/clients/tools/util/fileSearch");

const search = async (userId, query) => {
  const files = [{ file_id: "file-1", filename: "memo.txt" }];
  return (await createFileSearchTool({ userId, files })).invoke({ query });
};

(async () => {
  const request = JSON.parse(fs.readFileSync(0, "utf8"));
  const file = { path: "/tmp/memo.txt", originalname: "memo.txt", mimetype: "text/plain" };
  fs.writeFileSync(file.path, request.text);
  const req = { user: { id: "person-1" } };
  const upload = await uploadVectors({ req, file, file_id: "file-1" });
  const own = await search("person-1", request.query);
  const other = await search("person-2", request.query);
  console.log("RESULT " + JSON.stringify({ upload, own, other }));
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
"""

# Runs in the chat's container: two persons with an account each upload a file over the
# routes of the web server; the first one then deletes. The accounts exist only in the
# database of this test, the tokens are signed the way the chat does it at sign-in.
_PERSONS_CLIENT = r"""
const fs = require("fs");
const jwt = require("/app/node_modules/jsonwebtoken");
const mongoose = require("/app/node_modules/mongoose");
const base = "http://127.0.0.1:" + process.env.PORT;
const browser = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

(async () => {
  await mongoose.connect(process.env.MONGO_URI);
  const db = mongoose.connection.db;
  const person = async (name) => {
    const { insertedId } = await db.collection("users").insertOne({
      name, username: name, email: name + "@example.test", emailVerified: true,
      provider: "local", role: "USER", createdAt: new Date(), updatedAt: new Date(),
    });
    const token = jwt.sign({ id: String(insertedId) }, process.env.JWT_SECRET, { expiresIn: "5m" });
    const call = async (method, body, headers = {}) => {
      const answer = await fetch(base + "/api/files", {
        method, body,
        headers: { authorization: "Bearer " + token, "user-agent": browser, ...headers },
      });
      const text = await answer.text();
      let json; try { json = JSON.parse(text); } catch { json = text; }
      return { status: answer.status, body: json };
    };
    return {
      id: String(insertedId),
      list: () => call("GET"),
      upload: () => {
        const form = new FormData();
        form.append("endpoint", "Private-LLM");
        form.append("tool_resource", "file_search");
        form.append("message_file", "true");
        form.append("file_id", crypto.randomUUID());
        form.append("file", new Blob(["The memo of " + name + " is about the garden."],
          { type: "text/plain" }), "memo-" + name + ".txt");
        return call("POST", form);
      },
      remove: ({ file_id, filepath, source, embedded }) => call("DELETE",
        JSON.stringify({ files: [{ file_id, filepath, source, embedded }] }),
        { "content-type": "application/json" }),
    };
  };
  const state = async (file) => ({
    record: await db.collection("files").countDocuments({ file_id: file.file_id }),
    stored: fs.existsSync("/app" + file.filepath),
  });
  const [anna, ben] = [await person("anna"), await person("ben")];
  const uploads = [await anna.upload(), await ben.upload()];
  const files = uploads.map((upload) => upload.body);
  const before = [await state(files[0]), await state(files[1])];
  const foreign = await ben.remove(files[0]);
  const kept = await state(files[0]);
  const removed = await anna.remove(files[0]);
  const after = [await state(files[0]), await state(files[1])];
  const listed = (await anna.list()).body;
  console.log("RESULT " + JSON.stringify(
    { uploads, before, foreign, kept, removed, after, listed, ids: [anna.id, ben.id] }));
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
"""

# Runs in the RAG API's container: the status of a call per token.
_STATUS_CLIENT = r"""
import json, os, time, jwt, requests

base = "http://127.0.0.1:" + os.environ["RAG_PORT"]
claims = {"id": "person-1", "exp": int(time.time()) + 300}
key = os.environ["JWT_SECRET"]
tokens = {
    "none": None,
    "other key": jwt.encode(claims, key[::-1] + "x", algorithm="HS256"),
    "expired": jwt.encode({**claims, "exp": 1}, key, algorithm="HS256"),
    "valid": jwt.encode(claims, key, algorithm="HS256"),
}
status = {}
for name, token in tokens.items():
    headers = {"Authorization": "Bearer " + token} if token else {}
    for method, path in (("GET", "/health"), ("GET", "/ids"), ("POST", "/query")):
        body = {"file_id": "file-1", "query": "word", "k": 1} if method == "POST" else None
        answer = requests.request(method, base + path, json=body, headers=headers, timeout=60)
        status[f"{path} {name}"] = answer.status_code
print(json.dumps(status))
"""


def _run(*args: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(
        list(args), input=stdin, capture_output=True, text=True, timeout=600, check=False
    )
    if check:
        assert result.returncode == 0, (args, result.stdout[-2000:], result.stderr[-2000:])
    return result


def _compose_file(tmp_path: Path, key: str, chat_config: Path) -> Path:
    real = yaml.safe_load((CHAT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    values = common.parse_env_file(CHAT / ".env.example")
    values.update(
        LITELLM_API_KEY=key,
        VECTORDB_PASSWORD=secrets.token_hex(16),
        JWT_SECRET=secrets.token_hex(32),
        JWT_REFRESH_SECRET=secrets.token_hex(32),
        CREDS_KEY=secrets.token_hex(32),
        CREDS_IV=secrets.token_hex(16),
        SEARCH="false",
    )
    (tmp_path / ".env").write_text(
        "".join(f"{name}={value}\n" for name, value in values.items()), encoding="utf-8"
    )
    (tmp_path / "gateway.py").write_text(_GATEWAY, encoding="utf-8")
    kept = ("image", "environment", "healthcheck")
    doc = {
        "name": PROJECT,
        "services": {
            **{
                name: {field: real[name][field] for field in kept if field in real[name]}
                for name in (RAG_API, DATABASE)
            },
            CHAT_SERVICE: {
                **{
                    field: real[CHAT_SERVICE][field]
                    for field in ("image", "env_file", "environment")
                },
                "entrypoint": ["node", "api/server/index.js"],
                "init": True,
                "volumes": [f"{chat_config}:/app/librechat.yaml:ro"],
            },
            CHAT_DATABASE: {
                field: real[CHAT_DATABASE][field] for field in ("image", "command", "healthcheck")
            },
            GATEWAY: {
                "image": "python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930"
                "093949194a65c365dfb1b0fe13a4fa5b",
                "volumes": [f"{tmp_path / 'gateway.py'}:/gateway.py:ro"],
                "command": ["python", "-I", "/gateway.py"],
                # As LiteLLM's compose file has it: the shipped settings name the gateway.
                "networks": {"default": {"aliases": [gateway_address.NAME]}},
            },
        },
        "networks": {
            "default": {
                "name": f"{PROJECT}-net",
                "internal": True,
                "ipam": {"config": [{"subnet": str(SUBNET)}]},
            }
        },
    }
    path = tmp_path / "compose.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def chat_config() -> Path:
    return CHAT / "librechat.yaml"


@pytest.fixture(scope="module")
def file_search(tmp_path_factory, chat_config):
    key = secrets.token_hex(24)
    path = _compose_file(tmp_path_factory.mktemp("file-search"), key, chat_config)
    base = ["docker", "compose", "-p", PROJECT, "-f", str(path)]
    try:
        _run(*base, "up", "-d", "--wait", DATABASE, CHAT_DATABASE, GATEWAY)
        _run(*base, "up", "-d", RAG_API, CHAT_SERVICE)
        _wait_until_ready(base, RAG_API, ("python", "-c", _RAG_API_PROBE))
        _wait_until_ready(base, CHAT_SERVICE, ("node", "-e", _CHAT_PROBE))
        yield {"compose": base, "key": key}
    finally:
        _run(*base, "down", "-v", "--remove-orphans", check=False)


_RAG_API_PROBE = (
    "import os,urllib.request as u;"
    "u.urlopen('http://127.0.0.1:'+os.environ['RAG_PORT']+'/health',timeout=5)"
)
_CHAT_PROBE = (
    "fetch('http://127.0.0.1:'+process.env.PORT+'/health')"
    ".then((r)=>process.exit(r.ok?0:1),()=>process.exit(1))"
)


def _wait_until_ready(base: list[str], service: str, probe: tuple, within: float = 300) -> None:
    deadline = time.monotonic() + within
    while _run(*base, "exec", "-T", service, *probe, check=False).returncode:
        if time.monotonic() > deadline:
            pytest.fail(_run(*base, "logs", "--no-color", service, check=False).stdout[-4000:])
        time.sleep(2)


def _text_sections(base: list[str], file_id: str) -> int:
    query = f"SELECT count(*) FROM langchain_pg_embedding WHERE custom_id = '{file_id}'"
    shell = f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{query}"'
    return int(_run(*base, "exec", "-T", DATABASE, "sh", "-c", shell).stdout)


def test_the_chat_uploads_and_searches_through_the_gateway_only(file_search):
    base, key = file_search["compose"], file_search["key"]
    filler = "The weather stays calm and the garden needs water. " * 20
    text = "\n\n".join(f"Chapter {i} is about item{i}. {filler}" for i in range(6))
    output = _run(
        *base, "exec", "-T", CHAT_SERVICE, "node", "-e", _CHAT_CLIENT,
        stdin=json.dumps({"text": text, "query": "chapter about item4"}),
    ).stdout  # fmt: skip
    outcome = json.loads(re.search(r"^RESULT (.*)$", output, re.MULTILINE)[1])

    assert outcome["upload"]["embedded"] is True, outcome
    assert "Chapter 4 is about item4" in outcome["own"], outcome
    assert "item" not in outcome["other"], outcome

    recording = _run(*base, "exec", "-T", GATEWAY, "cat", "/tmp/recording.jsonl").stdout
    calls = [json.loads(line) for line in recording.splitlines()]
    assert {call["path"] for call in calls} == {"/v1/embeddings"}
    assert {call["authorization"] for call in calls} == {f"Bearer {key}"}
    sent = [item for call in calls for item in call["body"]["input"]]
    assert all(isinstance(item, str) for item in sent), "token ids instead of text"
    assert "chapter about item4" in sent
    assert all(any(f"item{i}." in item for item in sent) for i in range(6))

    log = _run(*base, "logs", "--no-color", RAG_API).stdout
    called = set(re.findall(r"HTTP Request: \w+ (\S+)", log))
    assert called == {f"{gateway_address.URL}/v1/embeddings"}


def test_the_rag_api_answers_only_calls_with_a_token_of_the_chat(file_search):
    base = file_search["compose"]
    output = _run(*base, "exec", "-T", RAG_API, "python", "-c", _STATUS_CLIENT).stdout
    status = json.loads(output.strip().splitlines()[-1])
    tokens = ("none", "other key", "expired", "valid")
    assert {name: status[f"/health {name}"] for name in tokens} == dict.fromkeys(tokens, 200)
    for path in ("/ids", "/query"):
        refused = {name: status[f"{path} {name}"] for name in tokens[:3]}
        assert refused == dict.fromkeys(tokens[:3], 401)
        assert status[f"{path} valid"] == 200


def test_a_person_deletes_a_file_of_the_file_search(file_search):
    base = file_search["compose"]
    output = _run(*base, "exec", "-T", CHAT_SERVICE, "node", "-e", _PERSONS_CLIENT).stdout
    outcome = json.loads(re.search(r"^RESULT (.*)$", output, re.MULTILINE)[1])

    assert [upload["status"] for upload in outcome["uploads"]] == [200, 200], outcome
    mine, theirs = (upload["body"] for upload in outcome["uploads"])
    assert mine["embedded"] is True and theirs["embedded"] is True, outcome
    assert outcome["before"] == [{"record": 1, "stored": True}] * 2, outcome

    assert outcome["foreign"]["status"] == 403, outcome
    assert outcome["kept"] == {"record": 1, "stored": True}, outcome

    assert outcome["removed"]["status"] == 200, outcome
    assert outcome["after"] == [
        {"record": 0, "stored": False},
        {"record": 1, "stored": True},
    ], outcome
    assert outcome["listed"] == [], outcome
    assert _text_sections(base, mine["file_id"]) == 0
    assert _text_sections(base, theirs["file_id"]) > 0

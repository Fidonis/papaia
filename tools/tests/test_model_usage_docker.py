"""The request log of agentgateway as it runs: the services of its compose file with the
pinned images, a real `render` and a stand-in for the model engine.

Needs Docker; skipped without it. It proves that neither the database nor a log holds what a
request or an answer said, that export and erasure act on real rows, that the retention
deletes, and that papaia-replay's client signs in and deletes.
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import live_names
import pytest
import yaml
from install_helpers import Installation, run_cli
from test_agentgateway import FLAGS, WORK_KEY, _give_keys, _profiles

from lib import (
    agentgateway,
    agentgateway_access,
    common,
    model_file,
    model_gateway,
    model_usage,
    person_core,
)

pytestmark = pytest.mark.skipif(
    shutil.which("docker") is None
    or subprocess.run(["docker", "info"], capture_output=True).returncode != 0,
    reason="Docker is not available",
)

PROJECT = live_names.project("model-usage", "PAPAIA_MODEL_USAGE_TEST_PROJECT")
# Every name Compose could take from an env file, so that nothing lands in a stack that
# runs on the same host.
NAMES = {"COMPOSE_PROJECT_NAME": PROJECT, "DOCKER_NETWORK": f"{PROJECT}-net",
         "PAPAIA_PROJECT": PROJECT}
SUBNET = live_names.subnet("PAPAIA_MODEL_USAGE_TEST_SUBNET")
SERVICES = ("agentgateway", "agentgateway-db", "agentgateway-db-maintenance", "model-guard",
            "localai")
# The values of the `user` field: chat account ids.
ANNA, BEN = "507f1f77bcf86cd799439011", "66b2a1e4c3f09d0012345678"
MARK = "XK7Q"
PY = ("python:3.12.16-alpine3.24"
      "@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89")

# Every text it sends or answers with carries the mark, none of which may be stored or
# logged.
_UPSTREAM = r'''
import http.server, json
MARK = "XK7Q"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, status, raw):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        text = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if "please-fail" in text:
            return self.send(500, json.dumps(
                {"error": {"message": MARK + "-UPSTREAMERROR"}}).encode())
        if "please-junk" in text:
            return self.send(200, (MARK + "-JUNK not json").encode())
        if "please-mistype" in text:
            return self.send(200, json.dumps({"choices": MARK + "-WRONGTYPE"}).encode())
        call = {"id": "c1", "type": "function", "function": {
            "name": "look", "arguments": json.dumps({"q": MARK + "-ANSWERARG"})}}
        if json.loads(text).get("stream") is True:
            events = [
                {"id": "x", "object": "chat.completion.chunk", "created": 1,
                 "model": "stand-in-answer", "choices": [{"index": 0, "delta": {
                     "role": "assistant", "content": MARK + "-STREAMED",
                     "tool_calls": [{"index": 0, **call}]}}]},
                {"id": "x", "object": "chat.completion.chunk", "created": 1,
                 "model": "stand-in-answer",
                 "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                 "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12}},
            ]
            stream = "".join(f"data: {json.dumps(e)}\n\n" for e in events)
            raw = (stream + "data: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers(); self.wfile.write(raw); return
        self.send(200, json.dumps({
            "id": "x", "object": "chat.completion", "created": 1,
            # The name of the model that answered is metadata and is kept.
            "model": "stand-in-answer",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": MARK + "-ANSWER", "tool_calls": [call]}}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12},
        }).encode())
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


def _docker(*args: str, stdin: str | None = None, check: bool = True) -> str:
    env = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"} | NAMES
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                          timeout=600, env=env)
    if check and done.returncode:
        raise AssertionError(f"docker {' '.join(args[:4])}: {done.stderr[-2000:]}")
    return done.stdout + (done.stderr if args[0] == "logs" else "")


class Stack:
    def __init__(self, inst: Installation, folder: Path):
        self.inst = inst
        (folder / "upstream.py").write_text(_UPSTREAM, encoding="utf-8")
        override = {
            "services": {
                "agentgateway": {"ports": ["127.0.0.1::4000", "127.0.0.1::15001"]},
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
            # As a setup run as root writes them: the upkeep must run as the owner of the
            # configuration all the same, by the override of `render`.
            f"PAPAIA_CONFIG_DIR={inst.config}\nUID=0\nGID=0\n"
            + "".join(f"{key}={value}\n" for key, value in NAMES.items()),
            encoding="utf-8")
        self.compose = [
            "compose", "-p", PROJECT,
            "-f", str(inst.repo / "src" / "ai" / "agentgateway" / "docker-compose.yml"),
            "-f", str(inst.config / agentgateway.OVERRIDE),
            "-f", str(folder / "test.yml"),
            "--env-file", str(folder / "test.env"), "--profile", "agentgateway",
        ]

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

    def port(self, inner: int) -> int:
        return int(_docker(*self.compose, "port", "agentgateway", str(inner)).rsplit(":", 1)[1])

    def psql(self, sql: str) -> str:
        return _docker(*model_usage.psql_command(self.container("agentgateway-db"))[1:],
                       "-v", "ON_ERROR_STOP=1", stdin=sql).strip()

    def rows(self) -> int:
        if self.psql("SELECT to_regclass('public.request_logs') IS NOT NULL;") != "t":
            return 0
        return int(self.psql("SELECT count(*) FROM public.request_logs;"))

    def wait_rows(self, expected: int) -> None:
        for _ in range(120):
            if self.rows() >= expected:
                return
            time.sleep(0.5)
        raise AssertionError(f"{self.rows()} of {expected} rows")

    def call(self, body: object, *, key: str = WORK_KEY, path: str = "/v1/chat/completions",
             headers: dict | None = None, port: int = 4000,
             method: str = "POST") -> tuple[int, bytes]:
        for attempt in range(60):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port(port), timeout=30)
                conn.request(method, path, json.dumps(body), {
                    "Authorization": f"Bearer {key}", "Content-Type": "application/json",
                    # The workplace's key may send this class to the chat alias.
                    "x-papaia-data-class": "public", **(headers or {})})
                answer = conn.getresponse()
                return answer.status, answer.read()
            except OSError:
                if attempt == 59:
                    raise
                time.sleep(1)
        raise AssertionError("unreachable")


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Stack:
    folder = tmp_path_factory.mktemp("model-usage")
    inst = Installation(folder, list(FLAGS))
    inst.setup(*FLAGS)
    env = common.parse_env_file(inst.config / ".env")
    profiles = [p for p in env["COMPOSE_PROFILES"].split(",") if p != "lifecycle"]
    common.write_env_file(inst.config / ".env", {
        "COMPOSE_PROFILES": ",".join([*profiles, "agentgateway"]), **NAMES,
        model_gateway.DEFAULT_MODEL_VAR: "priced-chat",
    })
    # A model with a price, behind the chat alias: what the stand-in answers is priced.
    models = inst.config / model_file.MODELS_FILE
    models.parent.mkdir(parents=True, exist_ok=True)
    models.write_text(yaml.safe_dump({"models": [
        {"name": "priced-chat", "url": "http://localai:8080/v1",
         "price": {"input": 2, "output": 10}},
        {"name": "unpriced-chat", "url": "http://localai:8080/v1"},
    ]}), encoding="utf-8")
    common.write_env_file(inst.repo / "src" / ".env", NAMES)
    run_cli(inst.repo, inst.config, "render")
    _give_keys(inst.config)
    run_cli(inst.repo, inst.config, "render")
    _profiles(inst.config)
    running = Stack(inst, folder)
    # Outside the `try`: `down -v` must not run for names that are not this run's own.
    running.check_isolated()
    try:
        running.up()
        yield running
    finally:
        running.down()


def _model(stack: Stack) -> str:
    """The chat alias of the workplace's key."""
    config = yaml.safe_load((stack.inst.config / agentgateway.CONFIG_FILE).read_text("utf-8"))
    keys = {k["metadata"]["name"]: k for k in config["llm"]["policies"]["apiKey"]["keys"]}
    allowed = keys["papaia-work"]["allowedModels"]
    assert "papaia-chat" in allowed, allowed
    return "papaia-chat"


def _chat(model: str, text: str, user: str | None = None, **more: object) -> dict:
    body = {"model": model, "messages": [{"role": "user", "content": text}], **more}
    if user is not None:
        body["user"] = user
    return body


def _chat_key(stack: Stack) -> str:
    return (stack.inst.config / agentgateway.CHAT_KEY_FILE).read_text("utf-8").strip()


@pytest.fixture(scope="module")
def traffic(stack: Stack) -> dict:
    """Requests whose every text carries the mark, the good ones and the failing ones."""
    model = _model(stack)
    tool = {"type": "function", "function": {
        "name": "look", "description": f"{MARK}-TOOLTEXT",
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}}
    history = [
        {"role": "user", "content": f"{MARK}-PROMPT"},
        {"role": "assistant", "content": None, "tool_calls": [{
            "id": "c0", "type": "function",
            "function": {"name": "look", "arguments": json.dumps({"q": f"{MARK}-TOOLARG"})}}]},
        {"role": "tool", "tool_call_id": "c0", "content": f"{MARK}-TOOLRESULT"},
    ]
    good = [
        stack.call({"model": model, "messages": history, "tools": [tool], "user": ANNA}),
        stack.call(_chat(model, f"{MARK}-PROMPT again", ANNA)),
        stack.call(_chat(model, f"{MARK}-PROMPT of another", BEN),
                   path=f"/v1/chat/completions?q={MARK}-QUERY",
                   headers={"User-Agent": f"{MARK}-CLIENTNAME"}),
        stack.call(_chat(model, f"{MARK}-PROMPT of nobody")),
        stack.call(_chat(model, "x", ANNA), headers={"Host": f"{MARK}-HOSTNAME"}),
        stack.call(_chat(model, f"{MARK}-PROMPT streamed", ANNA, stream=True)),
    ]
    bad = [
        stack.call({"model": model, "messages": f"{MARK}-BADMESSAGES", "user": ANNA}),
        stack.call(_chat(model, "x", ANNA, temperature=f"{MARK}-BADTYPE")),
        stack.call(_chat(f"{MARK}-UNKNOWNMODEL", "x", ANNA)),
        # The chat's key is not judged by class: a name of the caller's own passes
        # model-guard and is refused by the gateway itself, which makes a row of it. Asked
        # by an inner name, as the chat asks: such a key counts only from inside.
        stack.call(_chat(f"{MARK}-UNLISTEDMODEL", "x", ANNA), key=_chat_key(stack),
                   headers={"Host": "model-gateway:4000"}),
        stack.call(_chat(model, "x", ANNA), method=f"{MARK}-METHOD"),
        stack.call(_chat(model, "x", ANNA), path=f"/v1/chat/completions/{MARK}-PATH"),
        stack.call(_chat(model, "please-fail", ANNA)),
        stack.call(_chat(model, "please-junk", ANNA)),
        stack.call(_chat(model, "please-mistype", ANNA)),
    ]
    assert [status for status, _ in good] == [200] * len(good), good
    assert b"data:" in good[-1][1] and f"{MARK}-STREAMED".encode() in good[-1][1], good[-1]
    assert all(status != 200 for status, _ in bad), bad
    # Refused by the guard or before the gateway makes a row of them or not; the good ones do.
    stack.wait_rows(len(good))
    time.sleep(3)
    return {"model": model}


def test_neither_the_database_nor_a_log_holds_what_was_said(stack, traffic):
    dump = _docker("exec", stack.container("agentgateway-db"), "pg_dump", "-U", "agentgateway",
                   "-d", "agentgateway", "--data-only")
    assert "request_logs" in dump
    logs = "".join(_docker("logs", stack.container(s), check=False)
                   for s in SERVICES if s != "localai")
    # The audit row of a refused request names the model it asked for, as LiteLLM's do.
    audit = (stack.inst.config / "audit" / "outbox" / "litellm.jsonl").read_text("utf-8")
    audit = audit.replace(f"{MARK}-UNKNOWNMODEL", "a-model-nobody-serves")
    for text, where in ((dump, "database"), (logs, "logs"), (audit, "audit")):
        found = [line[max(0, line.find(word) - 150):line.find(word) + 150]
                 for line in text.splitlines() for word in (MARK, ANNA, BEN) if word in line]
        assert not found, (where, found[:5])


def test_a_person_stands_in_it_as_a_pseudonym_and_a_request_without_user_as_nobody(
        stack, traffic):
    key = model_usage.read_key(stack.inst.config)
    persons = set(stack.psql(
        "SELECT coalesce(agentgateway_user, '-') FROM public.request_logs "
        "WHERE http_status = 200;").splitlines())
    assert persons == {model_usage.pseudonym(key, ANNA), model_usage.pseudonym(key, BEN), "-"}
    assert stack.psql("SELECT DISTINCT agentgateway_group FROM public.request_logs "
                      "WHERE http_status = 200;") == "module:papaia-work"


def test_the_table_has_the_columns_and_the_trigger_the_code_relies_on(stack, traffic):
    columns = set(stack.psql(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'request_logs' "
        "AND table_schema = 'public';").splitlines())
    assert set(model_usage.COLUMNS) <= columns
    assert stack.psql("SELECT count(*) FROM pg_trigger WHERE tgname = 'papaia_scrub';") == "1"
    assert stack.psql("SELECT count(*) FROM public.request_log_payloads;") == "0"
    errors = set(stack.psql("SELECT error FROM public.request_logs "
                            "WHERE error IS NOT NULL;").splitlines())
    assert errors and all(e.isalpha() for e in errors), errors
    # The request the gateway refused for its model is a row, without the name.
    assert "Authorization" in errors, errors
    assert stack.psql("SELECT count(*) FROM public.request_logs WHERE error = 'Authorization' "
                      "AND attributes_json ? 'agw.ai.original_model';") == "0"


def test_a_request_is_recorded_with_its_cost(stack, traffic):
    # 7 tokens in at 2 and 5 out at 10 per million, whether the answer is streamed or not.
    # The stand-in names another model than asked, so the rates are found by the name
    # asked for.
    costs = stack.psql("SELECT coalesce(cost::text, '-') FROM public.request_logs "
                       "WHERE http_status = 200;").splitlines()
    assert costs and "-" not in costs, costs
    assert all(float(c) == pytest.approx(64e-6) for c in costs), costs


def test_the_manager_reads_the_prices_with_its_key_alone(stack, traffic):
    key = (stack.inst.config / agentgateway.MANAGER_KEY_FILE).read_text("utf-8").strip()
    status, body = stack.call(None, key=key, port=15001, path="/papaia/prices", method="GET")
    assert status == 200, body
    listed = json.loads(body)
    assert listed["currency"] == "USD"
    assert listed["models"]["priced-chat"] == listed["models"]["papaia-chat"] == {
        "input": "2", "output": "10"}
    status, body = stack.call(None, port=15001, path="/papaia/prices", method="GET")
    assert status == 401 and b"currency" not in body, (status, body)


def test_the_manager_reads_the_counts_and_no_single_request(stack, traffic):
    key = (stack.inst.config / agentgateway.MANAGER_KEY_FILE).read_text("utf-8").strip()
    status, raw = stack.call({}, key=key, path="/api/logs/analytics/summary", port=15001)
    assert status == 200, raw
    assert b"request" in raw.lower() and MARK.encode() not in raw
    for path in ("/api/logs", "/api/logs/search", "/api/config"):
        status, _ = stack.call({}, key=key, path=path, port=15001)
        assert status in (403, 404), (path, status)


def test_export_and_erasure_act_on_the_rows_of_one_person(stack, traffic):
    core = person_core.DockerCore(stack.inst.config, stack.inst.repo)
    anna = core._usage("export", {"ids": [ANNA]})["data"]["requests"]
    ben = core._usage("export", {"ids": [BEN]})["data"]["requests"]
    assert len(anna) >= 2 and len(ben) == 1, (anna, ben)
    good = [r for r in anna if r["http_status"] == 200]
    assert good[0]["agentgateway_group"] == "module:papaia-work"
    assert good[0]["total_tokens"] == 12
    assert good[0]["attributes_json"]["agw.ai.original_model"] == traffic["model"]
    # Every column of a row, and in none of them a text of a request.
    columns = set(stack.psql(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'request_logs' "
        "AND table_schema = 'public';").splitlines())
    assert all(set(row) == columns for row in anna), columns ^ set(anna[0])
    assert MARK not in json.dumps([anna, ben])

    assert core._usage("erase", {"ids": [ANNA]})["counts"] == {"gateway_usage_rows": len(anna)}
    assert core._usage("check", {"ids": [ANNA]})["counts"] == {"gateway_usage_rows": 0}
    assert core._usage("export", {"ids": [BEN]})["data"]["requests"] == ben
    pseudonym = model_usage.pseudonym(model_usage.read_key(stack.inst.config), ANNA)
    assert model_usage.noted(stack.inst.config, pseudonym) == [pseudonym]


def test_papaia_replay_signs_in_and_deletes_the_rows_of_a_sub(stack, traffic):
    sub = f"sub-{uuid.uuid4()}"
    account = "5f1d7f3a9d3e2b0012ab34cd"
    status, raw = stack.call(_chat(traffic["model"], "hello", account))
    assert status == 200, raw
    key = model_usage.read_key(stack.inst.config)
    named = f"agentgateway_user = '{model_usage.pseudonym(key, account)}'"
    for _ in range(60):
        if stack.psql(f"SELECT count(*) FROM public.request_logs WHERE {named};") == "1":
            break
        time.sleep(0.5)
    replay = stack.inst.repo / "src" / "infra" / "replay" / "replay.py"
    program = ("import json, pathlib, replay\n"
               "log = replay.UsageLog('agentgateway-db', 5432, pathlib.Path('/run/pw'), "
               "pathlib.Path('/run/key'))\n"
               f"print(json.dumps(log.erase(['{sub}', '{account}'])))")
    out = _docker(
        "run", "--rm", "--network", f"{PROJECT}_papaia-replay-usage-net",
        "--user", f"{os.getuid()}:{os.getgid()}", "-w", "/srv",
        "-v", f"{replay}:/srv/replay.py:ro",
        "-v", f"{stack.inst.config / model_usage.REPLAY_PASSWORD_FILE}:/run/pw:ro",
        "-v", f"{stack.inst.config / model_usage.PSEUDONYM_KEY_FILE}:/run/key:ro",
        PY, "python", "-c", program)
    assert json.loads(out) == {"usage_rows": 1}
    assert stack.psql(f"SELECT count(*) FROM public.request_logs WHERE {named};") == "0"


def test_the_role_of_papaia_replay_may_read_and_delete_rows_and_nothing_else(stack, traffic):
    rights = stack.psql(
        "SELECT string_agg(privilege_type, ',' ORDER BY privilege_type) FROM "
        "information_schema.role_table_grants WHERE grantee = 'papaia_replay';")
    assert rights == "DELETE,SELECT"
    assert stack.psql("SELECT rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles "
                      "WHERE rolname = 'papaia_replay';") == "f"


def test_the_upkeep_deletes_rows_older_than_the_retention(stack, traffic):
    # Also on a host where nobody was erased yet.
    (stack.inst.config / model_usage.LEDGER_FILE).unlink()
    before = stack.rows()
    stack.psql("UPDATE public.request_logs SET completed_at = now() - interval '100 days' "
               "WHERE id = (SELECT id FROM public.request_logs LIMIT 1);")
    _docker("restart", stack.container("agentgateway-db-maintenance"))
    for _ in range(60):
        if stack.rows() == before - 1:
            break
        time.sleep(1)
    assert stack.rows() == before - 1


def test_the_upkeep_deletes_again_what_an_erasure_deleted(stack, traffic):
    """A restore brings erased rows back. A row completed after the erasure stays."""
    sub, account = f"sub-{uuid.uuid4()}", "6a2e8c4b1f0d9a3355cd77ee"
    key = model_usage.read_key(stack.inst.config)
    named = f"agentgateway_user = '{model_usage.pseudonym(key, account)}'"
    count = f"SELECT count(*) FROM public.request_logs WHERE {named};"
    for _ in range(2):
        assert stack.call(_chat(traffic["model"], "hello", account))[0] == 200
    for _ in range(60):
        if stack.psql(count) == "2":
            break
        time.sleep(0.5)
    others = stack.rows() - 2
    stack.psql(f"CREATE TABLE backup AS SELECT * FROM public.request_logs WHERE {named};")
    core = person_core.DockerCore(stack.inst.config, stack.inst.repo)
    assert core._usage("erase", {"ids": [sub, account]})["counts"] == {"gateway_usage_rows": 2}

    # The restore; one of the two rows stands for a request made after the erasure.
    stack.psql("INSERT INTO public.request_logs SELECT * FROM backup;")
    stack.psql("UPDATE public.request_logs SET completed_at = now() + interval '1 hour' "
               "WHERE id = (SELECT id FROM backup LIMIT 1);")
    stack.psql("DROP TABLE backup;")
    assert stack.psql(count) == "2"
    maintenance = stack.container("agentgateway-db-maintenance")
    _docker("restart", maintenance)
    for _ in range(60):
        if stack.psql(count) == "1":
            break
        time.sleep(1)
    assert stack.psql(count) == "1"
    assert stack.psql(f"SELECT completed_at > now() FROM public.request_logs WHERE {named};") == "t"
    assert stack.rows() == others + 1

    # A ledger that cannot be read is an error in the log of the upkeep, not a silent run.
    ledger = stack.inst.config / model_usage.LEDGER_FILE
    text = ledger.read_bytes()
    ledger.write_bytes(b"{")
    _docker("restart", maintenance)
    for _ in range(30):
        if "invalid input syntax for type json" in _docker("logs", maintenance):
            break
        time.sleep(1)
    assert "invalid input syntax for type json" in _docker("logs", maintenance)
    ledger.write_bytes(text)


def _superuser(stack: Stack, sql: str, role: str = model_usage.DB_USER) -> str:
    command = model_usage.psql_command(stack.container("agentgateway-db"))[1:]
    command[command.index("-U") + 1] = role
    return _docker(*command, "-v", "ON_ERROR_STOP=1", stdin=sql).strip()


def _trigger(stack: Stack) -> str:
    return stack.psql("SELECT coalesce((SELECT tgenabled::text FROM pg_trigger "
                      "WHERE tgname = 'papaia_scrub'), 'gone');")


def test_the_gateway_signs_in_with_a_role_of_its_own_that_owns_its_tables(stack, traffic):
    env = json.loads(_docker("inspect", "--format", "{{json .Config.Env}}",
                             stack.container("agentgateway")))
    superuser = (stack.inst.config / agentgateway.DB_PASSWORD_FILE).read_text("ascii").strip()
    assert not [line for line in env if superuser in line]
    assert _superuser(stack, "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls "
                             "FROM pg_roles WHERE rolname = 'agentgateway_server';") == "f"
    owners = _superuser(stack, "SELECT DISTINCT tableowner FROM pg_tables "
                               "WHERE schemaname = 'public';")
    assert owners == model_usage.DB_ROLE
    assert stack.psql("SELECT current_user;") == model_usage.DB_ROLE


def test_the_gateways_role_cannot_take_the_guard_of_its_table_away(stack, traffic):
    """It owns the table and may switch the trigger off or drop it: both are undone at once.
    What keeps it there belongs to the superuser."""
    stack.psql("ALTER TABLE public.request_logs DISABLE TRIGGER papaia_scrub;")
    assert _trigger(stack) == "O"
    stack.psql("DROP TRIGGER papaia_scrub ON public.request_logs;")
    assert _trigger(stack) == "O"
    for statement in ("DROP EVENT TRIGGER papaia_scrub_attach;",
                      "ALTER EVENT TRIGGER papaia_scrub_attach DISABLE;",
                      "DROP FUNCTION public.papaia_scrub() CASCADE;",
                      "CREATE OR REPLACE FUNCTION public.papaia_scrub() RETURNS trigger "
                      "LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';",
                      "SET session_replication_role = replica;",
                      "COPY public.request_logs TO PROGRAM 'true';"):
        done = subprocess.run(
            [*model_usage.psql_command(stack.container("agentgateway-db")),
             "-v", "ON_ERROR_STOP=1", "-c", statement], capture_output=True, text=True)
        assert done.returncode, statement
    assert _trigger(stack) == "O"


def test_tables_made_by_the_superuser_become_the_gateways(stack, traffic):
    """A database from the time the gateway signed in as the superuser."""
    for table in _superuser(stack, "SELECT tablename FROM pg_tables "
                                   "WHERE schemaname = 'public';").split():
        _superuser(stack, f"ALTER TABLE public.{table} OWNER TO {model_usage.DB_USER};")
    _docker("restart", stack.container("agentgateway-db-maintenance"))
    for _ in range(60):
        if _superuser(stack, "SELECT DISTINCT tableowner FROM pg_tables "
                             "WHERE schemaname = 'public';") == model_usage.DB_ROLE:
            break
        time.sleep(1)
    _docker("restart", stack.container("agentgateway"))
    before = stack.rows()
    assert stack.call(_chat(traffic["model"], "hello", ANNA))[0] == 200
    stack.wait_rows(before + 1)


def _ready(stack: Stack) -> bool:
    """What the health check of the upkeep asks."""
    return subprocess.run(
        ["docker", "exec", stack.container("agentgateway-db-maintenance"), "sh",
         "/opt/papaia-db/ready.sh"], capture_output=True).returncode == 0


def _wait_until(condition, what: str) -> None:
    for _ in range(60):
        if condition():
            return
        time.sleep(1)
    raise AssertionError(what)


def test_the_upkeep_runs_as_the_owner_of_the_configuration(stack, traffic):
    """test.env names UID 0, which without capabilities reads none of the password files."""
    owner = stack.inst.config.stat()
    assert _docker("inspect", "--format", "{{.Config.User}}",
                   stack.container("agentgateway-db-maintenance")).strip() == (
        f"{owner.st_uid}:{owner.st_gid}")
    _wait_until(lambda: _ready(stack), "the upkeep is not healthy")


@pytest.mark.parametrize(("rel", "content", "said"), [
    # The gateway's own role still signs in and owns its tables in both cases.
    (agentgateway.DB_PASSWORD_FILE, b"not-the-password", "were not set up"),
    (agentgateway_access.DB_PASSWORD_FILE, b"", "cannot be read"),
])
def test_the_upkeep_is_unhealthy_while_the_roles_cannot_be_set_up(stack, traffic, rel, content,
                                                                  said):
    path, maintenance = stack.inst.config / rel, stack.container("agentgateway-db-maintenance")
    password = path.read_bytes()
    try:
        path.write_bytes(content)  # in place: the container mounts this one file
        _docker("restart", maintenance)
        _wait_until(lambda: said in _docker("logs", maintenance), said)
        assert not _ready(stack)
        # No statement ran with the empty value: the role keeps a password.
        assert _superuser(stack, "SELECT rolpassword IS NOT NULL FROM pg_authid "
                                 "WHERE rolname = 'agentgateway_server';") == "t"
    finally:
        path.write_bytes(password)
        _docker("restart", maintenance)
    _wait_until(lambda: _ready(stack), "the upkeep did not recover")


@pytest.mark.parametrize("statement", [
    "CREATE TABLE public.request_logs AS SELECT * FROM public.request_logs_kept WITH NO DATA",
    "SELECT * INTO public.request_logs FROM public.request_logs_kept LIMIT 0",
])
def test_a_request_log_made_from_a_query_gets_the_trigger_too(stack, traffic, statement):
    answer = stack.psql(
        "BEGIN; ALTER TABLE public.request_logs RENAME TO request_logs_kept; "
        f"{statement}; "
        "SELECT tgenabled FROM pg_trigger WHERE tgname = 'papaia_scrub' "
        "AND tgrelid = 'public.request_logs'::regclass; ROLLBACK;")
    assert answer == "O"


def test_a_request_to_a_model_without_a_price_has_no_cost(stack, traffic):
    # Last in the file: its row is one more than the tests above count.
    before = stack.rows()
    status, raw = stack.call(_chat("unpriced-chat", "hello"), key=_chat_key(stack),
                             headers={"Host": "model-gateway:4000"})
    assert status == 200, raw
    stack.wait_rows(before + 1)
    assert stack.psql(
        "SELECT coalesce(cost::text, '-') FROM public.request_logs "
        "WHERE attributes_json ->> 'gen_ai.request.model' = 'unpriced-chat';") == "-"


"""papaia-memory as it runs: the image built from its Dockerfile, a real PostgreSQL and
requests over HTTP (docs/adr/0050).

Needs Docker; skipped without it. The service listens on one loopback port of the host.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import live_names
import pytest
from audit_row_check import refused_rows
from memory_tokens import ISSUER, Realm

REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / "src" / "infra" / "memory"
DB_IMAGE = re.search(
    r"image: (postgres:\S+)",
    (REPO / "src" / "infra" / "me" / "docker-compose.yml").read_text(encoding="utf-8"),
).group(1)
PROJECT = live_names.project("memory-service", "PAPAIA_MEMORY_SERVICE_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_MEMORY_SERVICE_TEST_SUBNET")
ANNA, BEN = "anna-0001", "ben-0002"
GATEWAY = "k" * 43
ZERO = "00000000-0000-4000-8000-000000000000"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")


def _docker(*args: str, stdin: str | None = None) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin,
                            timeout=600)
    assert result.returncode == 0, result.stderr[-3000:]
    return result.stdout


class Answer:
    def __init__(self, response: http.client.HTTPResponse) -> None:
        self.status, self.headers = response.status, response.headers
        self.raw = response.read()
        self.json: Any = json.loads(self.raw)


class Service:
    def __init__(self, realm: Realm, port: int) -> None:
        self.realm, self.port = realm, port

    def send(self, method: str, path: str, token: str | None, body: Any = None,
             headers: dict[str, str] | None = None) -> Answer:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        fields = {} if token is None else {"Authorization": f"Bearer {token}"}
        fields.update(headers or {})
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        try:
            connection.request(method, path, data, fields)
            return Answer(connection.getresponse())
        finally:
            connection.close()

    def me(self, method: str, path: str = "", body: Any = None, sub: str = ANNA,
           etag: str | None = None, key: str | None = None, **claims: Any) -> Answer:
        headers = {}
        if method != "GET":
            headers["Idempotency-Key"] = f'"{key or uuid.uuid4()}"'
        if etag is not None:
            headers["If-Match"] = etag
        return self.send(method, "/api/me" + path, self.realm.token(sub=sub, **claims), body,
                         headers)

    def context(self, sub: str = ANNA, route_class: Any = "personal", **claims: Any) -> str:
        answer = self.send("POST", "/v1/context", self.realm.chat(sub, **claims),
                           {"route_class": route_class}, {"X-Papaia-Gateway-Key": GATEWAY})
        assert answer.status == 200, answer.json
        return answer.json["block"]

    def add(self, text: str, sub: str = ANNA, **fields: str) -> dict[str, Any]:
        answer = self.me("POST", "/memory/items", {"text": text, **fields}, sub)
        assert answer.status == 201, answer.json
        return answer.json["item"]

    def sql(self, statement: str) -> list[str]:
        return _docker("exec", "-i", f"{PROJECT}-db", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
                       "-U", "memory_owner", "-d", "memory", stdin=statement).splitlines()

    def propose(self, text: str, replaces: str | None = None, sub: str = ANNA) -> None:
        old = f"'{replaces}'" if replaces else "NULL"
        self.sql("INSERT INTO memory.entry (sub, kind, text, origin, state, replaces) VALUES "
                 f"('{sub}', 'fact', '{text}', 'learned', 'proposed', {old})")


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Iterator[Service]:
    folder = tmp_path_factory.mktemp("memory")
    realm = Realm(folder)
    secrets = folder / "secrets"
    secrets.mkdir()
    for role in ("owner", "person", "company", "lifecycle"):
        (secrets / f"memory_{role}_password").write_text(uuid.uuid4().hex)
    (secrets / "memory_gateway_key").write_text(GATEWAY)
    (folder / "jwks").mkdir()
    (folder / "jwks" / "certs").write_text(json.dumps(realm.jwks))
    port = live_names.port("PAPAIA_MEMORY_SERVICE_TEST_PORT")
    image, network = f"{PROJECT}:test", f"{PROJECT}-net"
    user = f"{os.getuid()}:{os.getgid()}"
    run = ["run", "-d", "--network", network]
    hard = ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", user,
            "-v", f"{secrets}:/run/secrets:ro"]
    names = [f"{PROJECT}-{part}" for part in ("db", "jwks", "service")]
    try:
        _docker("build", "-q", "-t", image, "-f", str(SOURCE / "Dockerfile"), str(REPO))
        _docker("network", "create", "--subnet", str(SUBNET), network)
        _docker(*run, "--name", names[0], "-e", "POSTGRES_DB=memory",
                "-e", "POSTGRES_USER=memory_owner", "-v", f"{secrets}:/run/secrets:ro",
                "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/memory_owner_password", DB_IMAGE)
        _docker(*run, "--name", names[1], *hard, "-v", f"{folder / 'jwks'}:/jwks:ro",
                "--entrypoint", "python3", image, "-m", "http.server", "-d", "/jwks", "8000")
        for _ in range(120):
            if subprocess.run(["docker", "exec", names[0], "pg_isready", "-h", names[0]],
                              capture_output=True).returncode == 0:
                break
            time.sleep(0.5)
        for _ in range(2):  # a second run changes nothing and is no error
            _docker("run", "--rm", "--network", network, *hard, "-e", f"MEMORY_DB_HOST={names[0]}",
                    image, "schema")
        _docker(*run, "--name", names[2], *hard, "-p", f"127.0.0.1:{port}:8080",
                "-e", f"MEMORY_DB_HOST={names[0]}", "-e", f"OIDC_ISSUER={ISSUER}",
                "-e", f"OIDC_JWKS_URL=http://{names[1]}:8000/certs", image, "serve")
        service = Service(realm, port)
        for _ in range(60):
            try:
                if service.send("GET", "/healthz", None).status == 200:
                    break
            except OSError:
                time.sleep(0.5)
        yield service
    finally:
        subprocess.run(["docker", "rm", "-fv", *names], capture_output=True)
        subprocess.run(["docker", "network", "rm", network], capture_output=True)
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)


@pytest.fixture
def service(stack) -> Service:
    stack.sql("TRUNCATE memory.entry, memory.person_setting, memory.company_version, "
              "memory.request, memory.audit_outbox")
    return stack


def _company(service: Service, text: str, data_class: str = "internal") -> None:
    service.sql("INSERT INTO memory.company_version (entry_id, version, kind, text, author, "
                f"data_class) VALUES (gen_random_uuid(), 1, 'rule', '{text}', 'c', '{data_class}')")


# ── What the model receives ───────────────────────────────────────────────


def test_a_fact_counts_in_the_next_chat_until_the_person_deletes_it(service):
    assert service.context() == ""
    item = service.add("Arbeitet im Einkauf")
    assert "Arbeitet im Einkauf" in service.context()
    assert service.me("POST", f"/memory/items/{item['id']}/delete", etag=item["etag"]).status == 200
    assert service.context() == ""


def test_the_context_is_that_of_the_person_and_the_module(service):
    service.add("Für alle Module")
    service.add("Nur im Chat", scope="chat")
    service.add("Nur in Work", scope="work")
    service.add("Geheimnis von Ben", sub=BEN)
    chat, work = service.context(), service.context(azp="papaia-work")
    assert "Für alle Module" in chat and "Nur im Chat" in chat and "Nur in Work" not in chat
    assert "Nur in Work" in work and "Nur im Chat" not in work
    assert "Ben" not in chat + work


@pytest.mark.parametrize("route_class", ["public", "internal", "partner_contact", None, "x", 9])
def test_personal_entries_stay_below_their_class(service, route_class):
    service.add("Arbeitet im Einkauf")
    _company(service, "Angebote immer netto")
    block = service.context(route_class=route_class)
    assert "Einkauf" not in block
    assert ("netto" in block) is (route_class in ("internal", "partner_contact"))


def test_the_person_switches_memory_off_and_it_counts_at_once(service):
    service.add("Arbeitet im Einkauf")
    _company(service, "Angebote immer netto")
    group = service.me("GET").json["groups"]["learning"]
    values = {**group["values"], "modules_off": ["chat"]}
    changed = service.me("PUT", "/learning", values, etag=group["etag"])
    assert changed.status == 200
    assert "Einkauf" not in service.context()
    assert "Einkauf" in service.context(azp="papaia-work")
    off = service.me("PUT", "/learning", {**values, "enabled": False}, etag=changed.json["etag"])
    assert off.status == 200
    assert "Einkauf" not in service.context(azp="papaia-work")
    assert "netto" in service.context()


def test_what_the_page_shows_is_what_the_model_gets(service):
    service.add("Arbeitet im Einkauf")
    service.add("Antworte knapp", kind="rule")
    _company(service, "Angebote immer netto")
    shown = service.me("GET", "/preview?module=chat").json["entries"]
    lines = [line for line in service.context().splitlines() if line.startswith("- ")]
    assert [line.split(") ", 1)[1] for line in lines] == [entry["text"] for entry in shown]
    assert [entry["level"] for entry in shown] == ["person", "person", "company"]


# ── Nobody reaches the memory of another ──────────────────────────────────


def test_the_entry_of_another_looks_like_one_that_does_not_exist(service):
    item = service.add("Geheimnis von Ben", sub=BEN)
    for action in ("update", "delete"):
        answers = [service.me("POST", f"/memory/items/{entry}/{action}", {"text": "x"}, etag="*")
                   for entry in (item["id"], ZERO)]
        for answer in answers:
            answer.json.pop("correlation_id")
        assert answers[0].status == answers[1].status == 404
        assert answers[0].json == answers[1].json
    pages = [service.me("GET"), service.me("GET", "/memory/items?q=Geheimnis"),
             service.me("GET", "/data/export"), service.me("GET", "/data/summary")]
    assert all(b"Geheimnis" not in page.raw for page in pages)
    assert pages[0].json["groups"]["memory"]["count"] == 0


def test_a_connection_forgets_the_person_after_each_request(service):
    code = (
        "from papaia_memory.__main__ import connect; from papaia_memory.store import Pool\n"
        "pool = Pool(lambda: connect('memory_person'), 1)\n"
        f"with pool.person('{ANNA}') as cur: cur.execute('SELECT memory.current_sub() AS s'); "
        "print(cur.fetchone()['s'])\n"
        "print(pool._free.get().execute('SELECT memory.current_sub()').fetchone()[0])\n"
    )
    out = _docker("exec", f"{PROJECT}-service", "python3", "-I", "-c", code)
    assert out.splitlines() == [ANNA, "None"]


def test_a_request_key_of_another_person_gives_nothing_away(service):
    key = str(uuid.uuid4())
    service.me("POST", "/memory/items", {"text": "Von Ben"}, BEN, key=key)
    answer = service.me("POST", "/memory/items", {"text": "Von Ben"}, ANNA, key=key)
    assert answer.status == 201
    assert service.sql("SELECT count(*) FROM memory.entry") == ["2"]


def test_no_way_in_without_the_right_token(service):
    realm = service.realm
    body, gateway = {"route_class": "personal"}, {"X-Papaia-Gateway-Key": GATEWAY}
    refused = [
        service.send("GET", "/api/me", None),
        service.send("GET", "/api/me", realm.chat()),
        service.send("GET", "/api/me", realm.token(azp="papaia-manager")),
        service.send("GET", "/api/me", realm.token(), headers={"X-Forwarded-User": BEN}).status
        == 200,
        service.send("POST", "/v1/context", realm.chat(), body),
        service.send("POST", "/v1/context", None, body, gateway),
        service.send("POST", "/v1/context", realm.token(), body, gateway),
        service.send("GET", "/v1/unknown", None),
    ]
    assert refused.pop(3) is True
    assert {answer.status for answer in refused} == {401}


def test_the_body_cannot_name_a_person_or_a_module(service):
    for more in ({"sub": BEN}, {"module": "work"}):
        answer = service.send("POST", "/v1/context", service.realm.chat(),
                              {"route_class": "personal", **more},
                              {"X-Papaia-Gateway-Key": GATEWAY})
        assert answer.status == 400
    answer = service.me("POST", "/memory/items", {"text": "x", "sub": BEN})
    assert answer.status == 422 and answer.json["errors"] == [
        {"pointer": "", "code": "unknown_key"}]


# ── Proposals ─────────────────────────────────────────────────────────────


def test_a_proposal_counts_only_once_confirmed_and_takes_the_old_place(service):
    old = service.add("Arbeitet im Einkauf")
    service.propose("Arbeitet im Vertrieb", old["id"])
    assert "Vertrieb" not in service.context()
    page = service.me("GET", "/proposals/items").json
    proposal = page["items"][0]
    assert proposal["fields"]["origin"]["created_by"] == "assistant"
    done = service.me("POST", f"/proposals/items/{proposal['id']}/update", {},
                      etag=proposal["etag"])
    assert done.status == 200
    block = service.context()
    assert "Vertrieb" in block and "Einkauf" not in block
    # Deleting the new entry leaves nothing of the old one behind.
    item = done.json["item"]
    service.me("POST", f"/memory/items/{item['id']}/delete", etag=item["etag"])
    assert service.sql("SELECT count(*) FROM memory.entry") == ["0"]


def test_a_rejected_proposal_is_gone_and_none_is_made_by_hand(service):
    service.propose("Arbeitet im Vertrieb")
    proposal = service.me("GET", "/proposals/items").json["items"][0]
    service.me("POST", f"/proposals/items/{proposal['id']}/delete", etag=proposal["etag"])
    assert service.sql("SELECT count(*) FROM memory.entry") == ["0"]
    assert service.me("POST", "/proposals/items", {"text": "x"}).status == 404


# ── Writes that meet each other ───────────────────────────────────────────


def test_a_repeated_request_does_nothing_twice(service):
    key = str(uuid.uuid4())
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(
            lambda _: service.me("POST", "/memory/items", {"text": "Einmal"}, key=key), range(8)))
    assert {a.status for a in answers} == {201}
    assert len({a.json["item"]["id"] for a in answers}) == 1
    assert len({a.json["operation_id"] for a in answers}) == 1
    assert service.sql("SELECT count(*) FROM memory.entry; "
                       "SELECT count(*) FROM memory.audit_outbox") == ["1", "1"]
    other = service.me("POST", "/memory/items", {"text": "Anders"}, key=key)
    assert (other.status, other.json["code"]) == (409, "conflict")


def test_a_refused_request_does_not_use_up_its_key(service):
    key = str(uuid.uuid4())
    hidden = "a" + chr(0x200B) + "b"
    assert service.me("POST", "/memory/items", {"text": hidden}, key=key).status == 422
    assert service.me("POST", "/memory/items", {"text": "ab"}, key=key).status == 201


def test_only_the_first_of_two_editors_wins(service):
    item = service.add("Alt")
    path = f"/memory/items/{item['id']}/update"
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(
            lambda i: service.me("POST", path, {"text": f"Neu {i}"}, etag=item["etag"]), range(6)))
    assert sorted(a.status for a in answers) == [200, 412, 412, 412, 412, 412]
    stale = next(a for a in answers if a.status == 412)
    winner = next(a for a in answers if a.status == 200)
    assert stale.json["etag"] == winner.json["item"]["etag"]
    assert service.me("POST", path, {"text": "x"}).status == 428


def test_deleted_text_does_not_come_back_through_a_repeat(service):
    key = str(uuid.uuid4())
    item = service.me("POST", "/memory/items", {"text": "Vertraulich"}, key=key).json["item"]
    service.me("POST", f"/memory/items/{item['id']}/delete", etag=item["etag"])
    again = service.me("POST", "/memory/items", {"text": "Vertraulich"}, key=key)
    assert again.status == 409
    dump = _docker("exec", f"{PROJECT}-db", "pg_dump", "-U", "memory_owner", "-a", "memory")
    assert "Vertraulich" not in dump


# ── Export and deletion ───────────────────────────────────────────────────


def test_the_person_exports_and_deletes_everything_after_a_fresh_sign_in(service):
    service.add("Eins")
    service.propose("Zwei")
    service.add("Von Ben", sub=BEN)
    old = int(time.time()) - 400
    etag = service.me("GET").json["groups"]["memory"]["etag"]
    for method, path in (("GET", "/data/export"), ("POST", "/data/memory/erase"),
                         ("POST", "/memory/delete_all")):
        for claims in ({"auth_time": old}, {"auth_time": None}):
            answer = service.me(method, path, etag=etag, **claims)
            assert (answer.status, answer.json["code"], answer.json["max_age"]) == (
                403, "step_up_required", 300)
    export = service.me("GET", "/data/export").json
    assert sorted(e["fields"]["text"] for e in export["entries"]) == ["Eins", "Zwei"]
    assert service.me("POST", "/memory/delete_all", etag=etag).json["deleted"] == 1
    receipt = service.me("POST", "/data/memory/erase").json
    assert (receipt["state"], receipt["deleted"]) == ("done", 1)
    assert service.sql("SELECT sub FROM memory.entry") == [BEN]


# ── Faults ────────────────────────────────────────────────────────────────


def _nested(depth: int) -> bytes:
    return b'{"text":' + b"[" * depth + b"]" * depth + b"}"


@pytest.mark.parametrize("body", [
    b"", b"[]", b"null", b"{", b'{"text": 5}', b'{"text": "  "}', b'{"text": "a\\u0000b"}',
    b'{"text": "\\ud800"}', b'{"text": "a\\u202eb"}', b'{"text": "x", "scope": "flow"}',
    b'{"text": "x", "kind": ["fact"]}', b"\xff\xfe", _nested(3000),
    json.dumps({"text": "x" * 501}).encode(),
], ids=range(14))
def test_a_malformed_entry_is_refused_as_such(service, body):
    answer = service.me("POST", "/memory/items", body)
    assert answer.status in (400, 422), answer.json
    assert service.sql("SELECT count(*) FROM memory.entry") == ["0"]


@pytest.mark.parametrize("path", [
    "/memory/items?limit=0", "/memory/items?limit=101", "/memory/items?page_token=-1",
    "/memory/items?page_token=x", "/memory/items?q=%00", "/memory/items?q=" + "x" * 65,
    "/memory/items?" + "&".join(f"a{i}=1" for i in range(20)),
], ids=range(7))
def test_a_malformed_query_is_refused(service, path):
    assert service.me("GET", path).status == 400


def test_search_takes_the_text_literally(service):
    service.add("100% Rabatt")
    service.add("Zehn Prozent")
    for text, count in (("100%25", 1), ("%25", 1), ("_", 0), ("'", 0), ("PROZENT", 1)):
        page = service.me("GET", f"/memory/items?q={text}").json
        assert len(page["items"]) == count, text


def test_pages_show_every_entry_once(service):
    for i in range(7):
        service.add(f"Eintrag {i}")
    seen, token = [], "0"
    while token is not None:
        page = service.me("GET", f"/memory/items?limit=3&page_token={token}").json
        seen += [item["fields"]["text"] for item in page["items"]]
        token = page["next_page_token"]
    assert sorted(seen) == [f"Eintrag {i}" for i in range(7)]


def test_a_large_or_doubled_request_is_refused(service):
    token = service.realm.token()
    assert service.send("POST", "/api/me/memory/items", token, b"x" * 8193).status == 400
    connection = http.client.HTTPConnection("127.0.0.1", service.port, timeout=20)
    connection.putrequest("GET", "/api/me")
    for sub in (ANNA, BEN):
        connection.putheader("Authorization", f"Bearer {service.realm.token(sub=sub)}")
    connection.endheaders()
    assert connection.getresponse().status == 400
    connection.close()


def test_many_persons_at_once_never_mix(service):
    people = [f"person-{i}" for i in range(12)]
    for person in people:
        service.add(f"Kennwort-{person}.", sub=person)
    tokens = {person: service.realm.chat(person) for person in people}

    def ask(person: str) -> bool:
        block = service.send("POST", "/v1/context", tokens[person], {"route_class": "personal"},
                             {"X-Papaia-Gateway-Key": GATEWAY}).json["block"]
        return re.findall(r"Kennwort-(person-\d+)\.", block) == [person]

    with ThreadPoolExecutor(24) as pool:
        assert all(pool.map(ask, people * 40))


# ── Traces ────────────────────────────────────────────────────────────────


def test_audit_rows_fit_the_schema_and_nothing_holds_the_text(service, tmp_path):
    item = service.add("Streng vertraulich")
    service.me("GET", "/memory/items?q=vertraulich")
    service.context()
    service.me("POST", "/memory/delete_all",
               etag=service.me("GET").json["groups"]["memory"]["etag"])
    rows = service.sql("SELECT row FROM memory.audit_outbox ORDER BY id")
    assert [json.loads(r)["operation"] for r in rows] == ["create", "delete_all"]
    assert json.loads(rows[0])["object_ref"]["id"] == item["id"]
    numbered = [{**json.loads(r), "source_seq": i} for i, r in enumerate(rows, 1)]
    (tmp_path / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in numbered))
    assert refused_rows(tmp_path) == []
    logs = subprocess.run(["docker", "logs", f"{PROJECT}-service"], capture_output=True, text=True)
    text = logs.stdout + logs.stderr + "".join(rows)
    assert "vertraulich" not in text.lower() and "eyJ" not in text
    assert ANNA not in logs.stdout + logs.stderr
    assert "fault" not in logs.stderr, logs.stderr[-2000:]

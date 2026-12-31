"""papaia-memory over HTTP (docs/adr/0052).

    python -I -m papaia_memory schema   creates the store or applies its migrations, and
                                        sets the role passwords
    python -I -m papaia_memory serve    listens on port 8080
    python -I -m papaia_memory gateway  the memory behind agentgateway (extproc.py), port 9001
    python -I -m papaia_memory hand-on  what the night does, now
    python -I -m papaia_memory person-export | person-erase
                                        the person actions of `papaia-ctl person`, for the
                                        person named by PAPAIA_PERSON_SUB

    POST /v1/context                 the gateway: the block for one model request
    POST /v1/company                 the gateway: the same for a module without a person
    POST /v1/learn                   the gateway: a message of the person to learn from
    /api/me/...                      Mein Bereich: the personal-area contract, version 2
    /api/shared/...                  Mein Bereich and the Manager: company and teams

Logs carry the route's pattern, the status and the correlation id: no token, no person, no
text, no path a caller made up.
"""

from __future__ import annotations

import http.server
import io
import json
import os
import queue
import re
import signal
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

from papaia_memory import delivery, migrations
from papaia_memory.auth import Forbidden, KeySet, Request, Tokens, Unauthenticated
from papaia_memory.context import DEFAULT_ROOM
from papaia_memory.gather import NIGHT, Gather
from papaia_memory.journal import Journal, JournalError, Keeper
from papaia_memory.judge import Judge, Unavailable, http_model, may_gather
from papaia_memory.service import Call, Memory, Problem, Rejected
from papaia_memory.settings import SettingsFile
from papaia_memory.shared import Shared
from papaia_memory.store import Pool
from papaia_memory.teams import Groups, Membership

PORT = 8080
MAX_BODY = 32768
TIMEOUT_SECONDS = 10
SECRETS = Path(os.environ.get("MEMORY_SECRETS_DIR", "/run/secrets"))
ROLES = ("person", "editor", "gather", "lifecycle", "audit")
AUDIT_CLIENT_DIR = Path(os.environ.get("MEMORY_AUDIT_CLIENT_DIR", "/run/papaia/audit"))
_CORRELATION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_UUID = r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"
BASE = "/api/me"
SHARED = "/api/shared"
_SCOPE = r"([A-Za-z0-9-]{1,64})"
# method, pattern, operation of Memory, status
ROUTES = [
    ("GET", re.compile(BASE), "groups", 200),
    ("GET", re.compile(BASE + "/preview"), "preview", 200),
    ("GET", re.compile(BASE + "/data/summary"), "summary", 200),
    ("GET", re.compile(BASE + "/data/export"), "export", 200),
    ("POST", re.compile(BASE + "/data/memory/erase"), "erase", 200),
    ("PUT", re.compile(BASE + r"/([a-z]{1,32})"), "replace_settings", 200),
    ("GET", re.compile(BASE + r"/([a-z]{1,32})/items"), "items", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items"), "create", 201),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/delete_all"), "delete_all", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items/" + _UUID + "/update"), "update", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items/" + _UUID + "/delete"), "delete", 200),
]
# The same for the entries of the company and of teams: operations of Shared.
SHARED_ROUTES = [
    ("GET", re.compile(SHARED + "/mine"), "mine", 200),
    ("GET", re.compile(SHARED + "/scopes"), "scopes", 200),
    ("POST", re.compile(SHARED + "/suggestions/" + _UUID + "/withdraw"), "take_back", 200),
    ("GET", re.compile(f"{SHARED}/scopes/{_SCOPE}"), "read", 200),
    ("PUT", re.compile(f"{SHARED}/scopes/{_SCOPE}/editors"), "name_editors", 200),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/suggest"), "suggest", 201),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/entries"), "create", 201),
    ("GET", re.compile(f"{SHARED}/scopes/{_SCOPE}/entries/{_UUID}/history"), "history", 200),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/entries/{_UUID}/update"), "update", 200),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/entries/{_UUID}/withdraw"), "withdraw", 200),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/suggestions/{_UUID}/accept"), "accept", 200),
    ("POST", re.compile(f"{SHARED}/scopes/{_SCOPE}/suggestions/{_UUID}/reject"), "reject", 200),
]
# What the Manager may not ask: the view of a person.
PERSON_ONLY = frozenset({"mine", "suggest", "take_back"})


def _room(body: Any) -> int:
    """Takes out how many characters of entries the model of the route has room for."""
    room = body.pop("room", DEFAULT_ROOM) if isinstance(body, dict) else DEFAULT_ROOM
    if type(room) is not int or room < 0:
        raise Problem(400, "malformed_request")
    return room


def log(message: str) -> None:
    print(f"papaia-memory: {message}", file=sys.stderr, flush=True)


def secret(name: str) -> str:
    return (SECRETS / name).read_text(encoding="utf-8").strip()


def connect(role: str) -> psycopg.Connection:
    return psycopg.connect(
        host=os.environ.get("MEMORY_DB_HOST", "papaia-memory-db"), dbname="memory", user=role,
        password=secret(f"{role}_password"), connect_timeout=5, autocommit=True,
        application_name="papaia-memory", options="-c statement_timeout=5000",
    )


def refuse_newer(role: str) -> None:
    """Before anything is done: a database a newer release wrote is left alone."""
    with connect(role) as connection:
        migrations.check(connection)


class Learner:
    """Learns in the background, so that no conversation waits for it. The queue is short
    and in memory: what does not fit is not learned, and nothing of a message is stored."""

    PER_PERSON = 5

    def __init__(self, memory: Memory, workers: int = 2, waiting: int = 200) -> None:
        self._memory = memory
        self._queue: queue.Queue[tuple[Request, str, str | None, bool, str, float]] = \
            queue.Queue(waiting)
        self._waiting: Counter[str] = Counter()
        self._lock = threading.Lock()
        for _ in range(workers):
            threading.Thread(target=self._work, daemon=True).start()

    def take(self, request: Request, message: Any, source: str | None, gathered: bool,
             correlation: str) -> bool:
        # An expired token still reads for a while, for a run that outlives it; it never writes.
        if request.expired or not self._memory.may_learn(message):
            return False
        with self._lock:
            if self._waiting[request.person.sub] >= self.PER_PERSON:
                return False
            try:
                self._queue.put_nowait(
                    (request, message, source, gathered, correlation, time.time()))
            except queue.Full:
                return False
            self._waiting[request.person.sub] += 1
        return True

    def _work(self) -> None:
        while True:
            request, message, source, gathered, correlation, handed_in = self._queue.get()
            try:
                teams = self._memory.gather_teams(request, message) if gathered else None
                counts = self._memory.learn(request, message, source, correlation, time.time(),
                                            handed_in)
                self._memory.gather(request, message, handed_in, teams)
                log("learn " + " ".join(f"{k}={v}" for k, v in counts.items()) + f" {correlation}")
            except Unavailable as error:
                log(f"learn no answer of the model ({error}) {correlation}")
            except Exception as error:  # noqa: BLE001 - the worker outlives every message
                log(f"learn fault {type(error).__name__} {correlation}")
            finally:
                with self._lock:
                    self._waiting[request.person.sub] -= 1
                    if self._waiting[request.person.sub] <= 0:
                        del self._waiting[request.person.sub]


class _Timed(io.RawIOBase):
    """Reads a connection until a point in time, however slowly the bytes come."""

    def __init__(self, connection: Any) -> None:
        self._connection, self.until = connection, 0.0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self._connection.settimeout(left)
        return int(self._connection.recv_into(buffer))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "papaia-memory", ""
    timeout = TIMEOUT_SECONDS
    tokens: Tokens
    memory: Memory
    shared: Shared
    learner: Learner
    keeper: Keeper | None = None
    unread = False

    def setup(self) -> None:
        super().setup()
        self._timed = _Timed(self.connection)
        self.rfile = io.BufferedReader(self._timed)

    def handle_one_request(self) -> None:
        # One time for the request line, the headers and the body together: a byte now and
        # then does not hold a connection open.
        self._timed.until = time.monotonic() + TIMEOUT_SECONDS
        super().handle_one_request()

    def log_message(self, *args: Any) -> None:
        """The request line may hold anything; `_handle` writes the log."""

    def _send(self, status: int, document: Any, etag: str | None = None) -> None:
        self.connection.settimeout(TIMEOUT_SECONDS)
        body = json.dumps(document, ensure_ascii=False).encode()
        kind = "application/problem+json" if status >= 400 else "application/json"
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if etag:
            self.send_header("ETag", etag)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> bytes:
        length = self._single("Content-Length") or "0"
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,6}", length) \
                or int(length) > MAX_BODY:
            self.close_connection = True
            raise Problem(400, "malformed_request")
        self.unread = False
        try:
            body = self.rfile.read(int(length))
        except TimeoutError:
            body = b""
        if len(body) != int(length):
            self.close_connection = True
            raise Problem(400, "malformed_request")
        return body

    def _single(self, name: str) -> str | None:
        """A header sent twice is a fault of the caller, not a choice for us."""
        values = self.headers.get_all(name) or []
        if len(values) > 1:
            raise Problem(400, "malformed_request")
        return values[0] if values else None

    def _answer(self, correlation: str) -> tuple[int, Any, str]:
        target = urllib.parse.urlsplit(self.path)
        authorization = self._single("Authorization")
        if self.command == "POST" and target.path in ("/v1/context", "/v1/learn"):
            request = self.tokens.context(authorization, self._single("X-Papaia-Gateway-Key"))
            body = self._json(self._body())
            if target.path == "/v1/learn":
                if not isinstance(body, dict) \
                        or set(body) - {"data_class"} != {"message", "conversation"}:
                    raise Problem(400, "malformed_request")
                source = body["conversation"]
                if not isinstance(source, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", source):
                    source = None
                taken = self.learner.take(request, body["message"], source,
                                          may_gather(body.get("data_class")), correlation)
                return 202, {"taken": taken}, "learn"
            room = _room(body)
            if not isinstance(body, dict) or set(body) != {"route_class"}:
                raise Problem(400, "malformed_request")
            return 200, {"block": self.memory.context(request, body["route_class"], room)}, \
                "context"
        if self.command == "POST" and target.path == "/v1/company":
            self.tokens.gateway(self._single("X-Papaia-Gateway-Key"))
            body = self._json(self._body())
            room = _room(body)
            # A request with a token is one of a person and has the way above.
            if authorization is not None or not isinstance(body, dict) \
                    or set(body) != {"module", "route_class"} \
                    or not isinstance(body["module"], str) or not body["module"]:
                raise Problem(400, "malformed_request")
            return 200, {"block": self.memory.company(body["module"], body["route_class"], room)}, \
                "company"
        shared = target.path.startswith(SHARED + "/")
        manager = False
        try:
            person = self.tokens.me(authorization)
        except Unauthenticated:
            if not shared:
                raise
            person, manager = self.tokens.editor(authorization), True
        raw = self._body()
        for method, pattern, name, status in SHARED_ROUTES if shared else ROUTES:
            match = pattern.fullmatch(target.path)
            if match and method == self.command and not (manager and name in PERSON_ONLY):
                try:
                    query = dict(urllib.parse.parse_qsl(target.query, max_num_fields=8))
                except ValueError:
                    raise Problem(400, "malformed_request") from None
                call = Call(person, f"{method} {target.path}", correlation, time.time(),
                            self._json(raw) if raw else None, self.tokens.digest(raw),
                            self._single("If-Match"),
                            self._single("Idempotency-Key"), query)
                target_object = self.shared if shared else self.memory
                return status, getattr(target_object, name)(call, *match.groups()), name
        raise Problem(404, "unknown_operation")

    @staticmethod
    def _json(raw: bytes) -> Any:
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            raise Problem(400, "malformed_request") from None

    def _handle(self) -> None:
        given = self.headers.get("X-Papaia-Correlation-Id", "")
        correlation = given if _CORRELATION_RE.fullmatch(given) else str(uuid.uuid4())
        name, more = "-", {}
        self.unread = self.headers.get("Content-Length", "0") != "0" \
            or len(self.headers.get_all("Content-Length") or []) > 1 \
            or "Transfer-Encoding" in self.headers
        if self.command == "GET" and self.path == "/healthz":
            self.close_connection = self.close_connection or self.unread
            # Erasures that wait for the backup target are named here, and in the log.
            journal = {"journal": self.keeper.fault or "ok", "journal_pending":
                       self.keeper.waiting} if self.keeper else {}
            self._send(200, {"status": "ok", **journal})
            return
        try:
            status, document, name = self._answer(correlation)
        except Unauthenticated:
            status, code = 401, "unauthorized"
        except Forbidden:
            status, code = 403, "forbidden"
        except Problem as problem:
            status, code, more = problem.status, problem.code, problem.more
        except Rejected as error:
            if error.reason == "stale":
                status, code = 412, "stale"
            else:
                status, code = 422, "invalid"
                where = "" if error.reason == "full" else "/text"
                more = {"errors": [{"pointer": where, "code": "not_allowed"}],
                        "module_code": f"memory.{error.reason}"}
        except Exception as error:  # noqa: BLE001 - the last line of defence, logged by kind
            status, code = 503, "maintenance"
            log(f"fault {type(error).__name__} {correlation}")
        if status >= 400:
            document = {"status": status, "code": code, "correlation_id": correlation, **more}
        if self.unread:
            # What is left of the request must not be read as the next one.
            self.close_connection = True
        log(f"{self.command} {name} {status} {correlation}")
        self._send(status, document,
                   document.get("etag") if status < 400 and "etag" in document else None)

    do_GET = do_POST = do_PUT = _handle


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # Every chat request of the installation comes through here; the default queue of five
    # refuses connections as soon as a few arrive together.
    request_queue_size = 256
    MAX_CONNECTIONS = 512
    # One address never takes the room of all others; the gateway keeps at most 100 open.
    PER_ADDRESS = 200

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self._open: Counter[str] = Counter()
        self._count = threading.Lock()

    def _enter(self, address: str) -> bool:
        with self._count:
            if self._open.total() >= self.MAX_CONNECTIONS \
                    or self._open[address] >= self.PER_ADDRESS:
                return False
            self._open[address] += 1
            return True

    def _leave(self, address: str) -> None:
        with self._count:
            self._open[address] -= 1
            if self._open[address] <= 0:
                del self._open[address]

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._enter(client_address[0]):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._leave(client_address[0])
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._leave(client_address[0])


def _realm(url: str, token: str | None = None) -> Any:
    if urllib.parse.urlsplit(url).scheme not in ("https", "http"):
        raise ValueError("the realm's address")
    context = ssl.create_default_context() if url.startswith("https:") else None
    request = urllib.request.Request(url)  # noqa: S310 - scheme checked above
    if token is not None:
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=3, context=context) as answer:  # noqa: S310
        return json.loads(answer.read(1 << 20))


def sweep(people: Pool, pause: float = 3600) -> None:
    """Deletes what has run out, once an hour."""
    while True:
        try:
            with people.person("papaia-memory") as cur:
                cur.execute("SELECT memory.sweep()")
        except Exception as error:  # noqa: BLE001 - the next round tries again
            log(f"sweep fault {type(error).__name__}")
        time.sleep(pause)


def tidy(gather: Gather, pause: float = 60, hour: int = 60) -> None:
    """Once a minute deletes what may no longer wait, once an hour writes the audit rows, once a
    day hands on what enough persons said."""
    rounds = 0
    while True:
        try:
            gather.forget()
            if rounds % hour == 0:
                gather.audit(time.time())
            now = datetime.now(timezone.utc)
            if now.hour >= NIGHT and gather.night(now.date()):
                log("gathered")
        except Exception as error:  # noqa: BLE001 - the next round tries again
            log(f"tidy fault {type(error).__name__}")
        rounds += 1
        time.sleep(pause)


def settings_file() -> SettingsFile:
    return SettingsFile(Path(os.environ.get("MEMORY_SETTINGS_FILE",
                                            "/run/papaia-memory/settings.json")))


def model() -> Judge:
    env = os.environ
    gateway, alias = env.get("MEMORY_MODEL_URL", ""), env.get("MEMORY_MODEL", "papaia-structured")
    key_file = Path(env.get("MEMORY_MODEL_KEY_FILE", "/run/papaia-memory/model-key"))
    return Judge(http_model(gateway, lambda: key_file.read_text(encoding="utf-8").strip(), alias)
                 if gateway else None)


def gatherer(people: Pool, settings: SettingsFile, judge: Judge) -> Gather:
    return Gather(people, Pool(lambda: connect("memory_gather"), 2), settings, judge,
                  secret("memory_gateway_key").encode())


def hand_on() -> None:
    """What the night does, now."""
    refuse_newer("memory_person")
    gatherer(Pool(lambda: connect("memory_person"), 1), settings_file(), model()).hand_on()


def serve() -> None:
    refuse_newer("memory_person")
    env = os.environ
    keys = env["OIDC_JWKS_URL"]
    # The same realm, the endpoint beside the keys.
    userinfo = env.get("OIDC_USERINFO_URL") or keys.removesuffix("/certs") + "/userinfo"
    settings = settings_file()
    groups = Groups(Path(env.get("MEMORY_GROUPS_FILE", "/run/papaia-platform/groups.json")))
    judge = model()
    stop = threading.Event()
    journal = Journal.from_env()
    if journal is not None:
        # Before the first request: a restored store holds what was erased since.
        keeper = Handler.keeper = Keeper(journal, lambda: connect("memory_audit"), log)
        with connect("memory_audit") as connection:
            keeper.step(connection)
        threading.Thread(target=keeper.run, args=(stop,), daemon=True).start()
    people = Pool(lambda: connect("memory_person"))
    Handler.tokens = Tokens(env["OIDC_ISSUER"], KeySet(lambda: _realm(keys)),
                            secret("memory_gateway_key"))
    gather = gatherer(people, settings, judge)
    Handler.memory = Memory(people, settings, groups,
                            Membership(lambda token: _realm(userinfo, token)), judge,
                            gather, journal)
    Handler.shared = Shared(people, Pool(lambda: connect("memory_editor"), 4), settings, groups,
                            judge, journal)
    Handler.learner = Learner(Handler.memory)
    threading.Thread(target=sweep, args=(people,), daemon=True).start()
    threading.Thread(target=tidy, args=(gather, float(env.get("MEMORY_TIDY_SECONDS", "60")),
                                        int(env.get("MEMORY_AUDIT_ROUNDS", "60"))),
                     daemon=True).start()
    server = Server(("", PORT), Handler)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    url = env.get("MEMORY_AUDIT_URL", "")
    if url:
        threading.Thread(target=delivery.run, daemon=True, args=(
            lambda: connect("memory_audit"), delivery.https_ingest(url, AUDIT_CLIENT_DIR), log,
            stop)).start()
    log(f"listening on {PORT}")
    server.serve_forever()
    stop.set()


def schema() -> None:
    with connect("memory_owner") as connection, connection.transaction():
        for done in migrations.upgrade(connection):
            log(done)
        connection.execute(Path(__file__).with_name("journal.sql").read_bytes())
        for role in ROLES:
            connection.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                sql.Identifier(f"memory_{role}"), sql.Literal(secret(f"memory_{role}_password"))))
    # Every start comes through here, also the first one after a restore: what was erased
    # since the restore point goes before the service starts.
    journal = Journal.from_env()
    if journal is not None:
        with connect("memory_lifecycle") as connection:
            count = journal.replay(connection)
        if count:
            log(f"erased again what a restore brought back: {count}")


def person(function: str, journal: Journal | None = None) -> tuple[Any, list[dict[str, Any]]]:
    """Runs one of the two functions of the role memory_lifecycle. The answer is the only
    line on standard output; `papaia-ctl person` checks and audits it."""
    sub = os.environ.get("PAPAIA_PERSON_SUB", "")
    if not 1 <= len(sub) <= 255:
        raise SystemExit("PAPAIA_PERSON_SUB names no person")
    with connect("memory_lifecycle") as connection, connection.transaction():
        migrations.check(connection)
        row = connection.execute(
            sql.SQL("SELECT memory.{}(%s)").format(sql.Identifier(function)), (sub,)).fetchone()
        # In the same transaction: without the entry at the backup target nothing is erased.
        entries = [] if journal is None else journal.append([{
            "id": str(uuid.uuid4()), "ref": journal.ref(sub), "kind": "erase_subject",
            "object_ref": "person", "reason": "person_erase",
            "at": connection.execute("SELECT clock_timestamp()::timestamptz(3)").fetchone()[0]}])
        return row[0], entries


def gateway() -> None:
    # Imported here: only this command needs gRPC and the protocol of the model gateway.
    from papaia_memory import extproc

    raise SystemExit(extproc.main())


def person_export() -> None:
    print(json.dumps({"format": "papaia.memory-export/1", **person("person_export")[0]},
                     ensure_ascii=False))


def person_erase() -> None:
    deleted, entries = person("person_erase", Journal.from_env())
    print(json.dumps({"categories": [{"id": "memory", "state": "done", "deleted": deleted}],
                      "journal": entries}))


if __name__ == "__main__":
    commands = {"serve": serve, "schema": schema, "hand-on": hand_on, "gateway": gateway,
                "person-export": person_export, "person-erase": person_erase}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit(f"usage: python -I -m papaia_memory {'|'.join(commands)}")
    try:
        commands[sys.argv[1]]()
    except JournalError as error:
        raise SystemExit(f"papaia-memory: erasure journal: {error}. Nothing was erased or "
                         "started") from None
    except migrations.SchemaError as error:
        raise SystemExit(f"papaia-memory: {error}. Nothing was changed or started") from None

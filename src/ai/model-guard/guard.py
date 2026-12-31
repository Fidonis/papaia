# ═══════════════════════════════════════════════════════════════════════════
# papAIa — model-guard · external authorization of the model gateway
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# agentgateway asks this service before it sends a request on (extAuthz, HTTP protocol):
# the check request has the method, the path and the body of the client's request and
# the headers the gateway is told to forward. 200 lets the request pass; every other
# answer reaches the client as it is, status, headers and body. Standard library only.
#
# The platform halt, the class guard (ADR 0031, docs/model-gateway.md), its audit outbox
# and the delivery over mutual TLS are those of ../litellm/papaia_hooks.py, loaded with
# stand-ins for the two LiteLLM and FastAPI names it uses: the same files, the same
# refusals, the same audit rows. Loading it starts the delivery when PAPAIA_AUDIT_URL is
# set. The memory of a person is not part of this service: it changes requests and
# answers, which an authorization cannot.
#
# What the gateway has to send, next to method, path and the whole body (the path in its
# /v1 form, see below):
#   x-papaia-key-id          SHA-256 of the key in hex, set by the gateway itself
#   content-type             carries the boundary of a multipart body
#   content-encoding         as the client sent it: the gateway unpacks a compressed body
#                            only after the check, so any but `identity` is refused
#   x-papaia-data-class      as the client sent it
#   x-papaia-correlation-id  as the client sent it
#   x-papaia-entry           `internal` or `public`: whether the request comes from inside
#                            the installation, set by the gateway itself
#   x-forwarded-for, x-forwarded-host, x-forwarded-proto, x-real-ip, forwarded
#                            as the client sent them: what a reverse proxy adds
#
# The key file (format papaia.model-keys/1, read again when its file identity changes)
# holds per key id what the metadata of a LiteLLM key holds today:
#
#   {"format": "papaia.model-keys/1", "generated_at": "2026-01-01T00:00:00Z",
#    "keys": {"<key id>": {"module": "<name>", "need_classes": {"<alias>": "<class>"},
#                          "judged": true}}}
#
# The entry of an add-on that declares the need for it (feature `transcription`) also holds
# `"transcription": true`: its key takes /v1/audio/transcriptions, and no other speech route.
#
# The folder of the file is mounted read-only, as the folder of the halt is.
#
# The same folder holds `pseudonym-key`. For a request that passes and names a person in the
# field `user` of its body, the answer carries `x-papaia-person`: the HMAC-SHA-256 of that
# value under the key, in hex. The gateway records it with the request instead of the value
# (docs/model-gateway.md, "agentgateway"). Without the key, or with a value that is no text,
# the answer carries no such header; a request is never refused for it, and the value is
# neither logged nor stored here.
#
# Which models a key may name is not checked here: an alias without a declared class counts
# as the highest one and the header may lower it. The gateway has to hold each judged key to
# its models with `allowedModels`; a key without that list is not limited by the gateway.
#
# `judged: false` is a key that is not judged by class, as the master key today. It is for
# the callers inside the installation: it passes only with `x-papaia-entry: internal` and
# without any of the proxy headers, whatever their value, and so not on the public address
# (403 route_refused). Every
# request is checked in this order: the halt (503 platform_halt), the key (503
# key_file_unavailable, 403 unknown_key), the route (403 route_refused), then, for a
# judged key, the class guard, which reads the body's field names and the query. A body
# that names `model` or a routing field twice, in any spelling, is refused for every key,
# and so is a JSON body that cannot be read; a form that cannot be
# read is refused for a judged key (all 400 routing_field_refused). The model is the one
# the body names; the listing has none and passes. Every error inside this service refuses.
# No message content is logged or stored.
#
# Only the routes below pass, by method and exact path without the query; nothing is
# decoded or normalized. agentgateway (v1.8.1) reads a request as a model request only on
# the /v1 form of its path: /chat/completions and the other unversioned forms it sends on
# without counting their usage, a JSON body with the model name as the client wrote it,
# so they are refused here. For the callers that use them the gateway has to rewrite them
# to /v1 before it asks: a transformation of `:path` on the gateway itself, which runs
# before the policies of the LLM routes.
#
# There is no health route: the path is the client's own, so any path that answers 200
# without the checks would let a request through them.

import asyncio
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import threading
import types
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _stand_in(name, **names):
    module = types.ModuleType(name)
    module.__dict__.update(names)
    sys.modules.setdefault(name, module)


class _Refused(Exception):
    """The part of fastapi.HTTPException the hooks use."""

    def __init__(self, status_code, detail=None, headers=None):
        super().__init__(status_code)
        self.status_code, self.detail, self.headers = status_code, detail, headers


_stand_in("litellm")
_stand_in("litellm.integrations")
_stand_in("litellm.integrations.custom_logger", CustomLogger=type("CustomLogger", (), {}))
_stand_in("fastapi", HTTPException=_Refused)
# Next to this file, otherwise in the folder of the LiteLLM service.
sys.path.append(str(Path(__file__).resolve().parent.parent / "litellm"))

import papaia_hooks as hooks  # noqa: E402
from fastapi import HTTPException  # noqa: E402

# In a folder of its own, which is what gets mounted: a single-file mount keeps the file a
# rename has replaced, so a withdrawn key would pass until a restart.
KEYS_FILE = "/run/papaia-model-keys/model-keys.json"
KEYS_FORMAT = "papaia.model-keys/1"
KEYS_MAX_BYTES = 1024 * 1024
# The key of the pseudonym a person is recorded under: its text, without the white space
# around it, is the key (tools/lib/model_usage.py and src/infra/replay/replay.py compute
# the same value).
PSEUDONYM_KEY_FILE = "/run/papaia-model-keys/pseudonym-key"
PSEUDONYM_KEY_MIN = 32
PSEUDONYM_KEY_MAX = 512
PERSON_HEADER = "x-papaia-person"
PORT = 8000
# The address the service listens on, or a name that resolves to it. The service sits in
# more than one network; with the alias of the gateway's network here, a container of
# another network does not reach it. Every address when unset.
BIND_ENV = "MODEL_GUARD_BIND"
KEY_ID_HEADER = "x-papaia-key-id"
ENTRY_HEADER = "x-papaia-entry"
INTERNAL_ENTRY = "internal"
# What a reverse proxy adds to a request it passes on. The gateway marks a request as public
# by them too, but does not see a value that is not UTF-8.
PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
                 "forwarded")
# The gateway sets it on every check: `false` for a whole body, `true` for only its start.
PARTIAL_HEADER = "x-envoy-auth-partial-body"
# Has to be at least the gateway's own limit for the body it sends along.
MAX_BODY_BYTES = 64 * 1024 * 1024
# The most `[` a JSON body may hold: every array costs memory beside its bytes. The other
# values are not bounded: reading a body of short strings takes some twelve times its size.
MAX_ARRAYS = 1_000_000
_OBJECT_START_RE = re.compile(r"[ \t\n\r]*\{")
# The routes of MODULE_ROUTES and AUDIO_ROUTES in tools/lib/model_gateway.py, each in the
# one form the gateway serves; /models is a listing for it too.
LISTING_ROUTES = frozenset({("GET", "/v1/models"), ("GET", "/models")})
MODEL_ROUTES = frozenset(
    ("POST", path) for path in ("/v1/chat/completions", "/v1/embeddings", "/v1/rerank")
)
AUDIO_ROUTES = frozenset(
    ("POST", path) for path in ("/v1/audio/transcriptions", "/v1/audio/speech")
)
# Of the judged keys only the one of this module with a speech route takes all AUDIO_ROUTES,
# as module_routes() there gives them.
VOICE_MODULE = "papaia-work"
VOICE_ALIASES = frozenset({"voice-stt", "voice-tts"})
# The one speech route of an add-on whose entry says `transcription` (TRANSCRIPTION_ROUTES
# there).
TRANSCRIPTION_ROUTES = frozenset({("POST", "/v1/audio/transcriptions")})
# The entry of LiteLLM's master key while an add-on still holds it (lib/addon_master_key.py
# of the tools): embeddings and reranking, whatever its list of models says.
SHARED_KEY_MODULE = "addon-shared-key"
SHARED_KEY_ROUTES = LISTING_ROUTES | {("POST", "/v1/embeddings"), ("POST", "/v1/rerank")}
# The routes whose body is multipart form data; every other body is JSON.
FORM_PATHS = ("/v1/audio/transcriptions",)
# The fields of which a body may hold one, in any spelling.
ONCE_FIELDS = frozenset({"model", "extra_body", *hooks.ROUTING_FIELDS, *hooks.SENT_APART_FIELDS})
# What stands for an object below the top level: whether it names a route, and no more.
_NAMES_NO_ROUTE: dict = {}
_NAMES_ROUTE: dict = {"model": None}
MESSAGES = {
    "unknown_key": (
        "Der Schlüssel ist dem Modell-Zugang nicht bekannt. "
        "The key is not known to the model gateway."
    ),
    "key_file_unavailable": (
        "Die Schlüsseldaten sind nicht verfügbar. The key data is not available."
    ),
    "invalid_request": "Die Anfrage kann nicht geprüft werden. The request cannot be checked.",
    "request_too_large": "Die Anfrage ist zu groß. The request is too large.",
    "route_refused": (
        "Dieser Weg ist am Modell-Zugang nicht freigegeben. "
        "The model gateway does not serve this route."
    ),
    "guard_unavailable": (
        "Die Prüfung der Anfrage ist nicht möglich. The request cannot be checked at the moment."
    ),
}
_KEYS_FIELDS = {"format", "generated_at", "keys"}
_KEY_FIELDS = {"module", "need_classes", "judged"}
# In an entry only with the value true.
_TRANSCRIPTION = "transcription"
# A module name, the pattern of tools/lib/model_gateway.py (_MODULE_RE).
_MODULE_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_MODULE_MAX = 64
# A boundary holds the characters of RFC 2046 only: a backslash, above all, is an escape
# to some parsers and part of the boundary to others.
_BOUNDARY_RE = re.compile(
    r"multipart/form-data[ \t]*;[ \t]*boundary="
    r"""(?:"([0-9A-Za-z'()+_,./:=? -]{1,70})"|([0-9A-Za-z'()+_,./:=?-]{1,70}))[ \t]*""",
    re.IGNORECASE,
)
# The only two header lines of a form part. The name comes first and holds no quote or
# backslash, so no reader of the line can find another one.
_DISPOSITION_RE = re.compile(
    rb'(?i:content-disposition):[ \t]*form-data;[ \t]*name="([^"\\\r\n]*)"'
    # An unquoted value takes no blank: beside the blanks that may end the line it would
    # make a line that does not match cost the square of its length.
    rb'(?:;[ \t]*filename\*?=(?:"[^"\r\n]*"|[^; \t"\r\n]*))*[ \t]*'
)
_PART_TYPE_RE = re.compile(rb"(?i:content-type):[^\r\n]*")


def _log(reason):
    print(f"model_guard: {reason}", file=sys.stderr, flush=True)


# ── the body ────────────────────────────────────────────────────────────────


class _Object(dict):
    """A JSON object that remembers which of its names occurred twice."""

    def __init__(self, pairs):
        super().__init__(pairs)
        self.repeated = frozenset()
        if len(self) != len(pairs):
            counts = Counter(n for n, _ in pairs)
            self.repeated = frozenset(n for n, count in counts.items() if count > 1)


def _top_object(text):
    """The object a JSON text holds, as an _Object; None when it holds something else or
    more arrays than MAX_ARRAYS. The objects below it are replaced while they are read by one
    of two markers: kept, a body of many small ones takes some two hundred times its own
    size."""
    if not _OBJECT_START_RE.match(text) or text.count("[") > MAX_ARRAYS:
        return None
    last = []

    def keep(pairs):
        last[:] = [pairs]
        return _NAMES_ROUTE if hooks._names_route(dict(pairs), nested=True) else _NAMES_NO_ROUTE

    # The outermost object is the last one to end.
    json.loads(text, object_pairs_hook=keep)
    return _Object(last[0])


def _form_fields(content_type, body):
    """(name, value) of every part of a multipart body, or None when it is not read in
    one way only: no preamble, no other header lines, nothing after the last boundary."""
    found = _BOUNDARY_RE.fullmatch(content_type) if isinstance(content_type, str) else None
    if not found:
        return None
    delimiter = b"\r\n--" + (found[1] or found[2]).encode("latin-1")
    pieces = (b"\r\n" + body).split(delimiter)
    if len(pieces) < 3 or pieces[0] or pieces[-1] not in (b"--", b"--\r\n"):
        return None
    fields = []
    for piece in pieces[1:-1]:
        head, separator, value = piece.partition(b"\r\n\r\n")
        if not piece.startswith(b"\r\n") or not separator:
            return None
        names = []
        for line in head[2:].split(b"\r\n"):
            disposition = _DISPOSITION_RE.fullmatch(line)
            if disposition:
                names.append(disposition[1])
            elif not _PART_TYPE_RE.fullmatch(line):
                return None
        if len(names) != 1:
            return None
        fields.append((names[0].decode("utf-8", "replace"), value))
    return fields


def read_body(path, content_type, body):
    """(fields, model, repeated, user) of a request body. The fields are its names, each
    with None but `extra_body` with a marker of what it names; they are None when the body
    cannot be read or names one of ONCE_FIELDS twice (`repeated`). The model is None
    without one, `user` is None unless the field `user` holds a text. Nothing else of the
    body leaves this function."""
    try:
        if path in FORM_PATHS:
            fields = _form_fields(content_type, body)
            if fields is None:
                return None, None, False, None
            document = _Object(fields)
            model = document.get("model")
            model = model.decode("utf-8") if model is not None else None
            user = document.get("user")
            user = user.decode("utf-8", "replace") if user is not None else None
        else:
            # Decoded here: json.loads takes UTF-16 and UTF-32 bytes too.
            document = _top_object(body.decode("utf-8"))
            if document is None:
                return None, None, False, None
            model = document.get("model")
            user = document.get("user")
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, None, False, None
    spellings = Counter(name.casefold() for name in document)
    twice = {name.casefold() for name in document.repeated}
    twice.update(name for name, count in spellings.items() if count > 1)
    if twice & ONCE_FIELDS:
        return None, None, True, None
    fields = dict.fromkeys(document)
    for name, value in document.items():
        if name.casefold() == "extra_body" and value is not None:
            fields[name] = value if isinstance(value, dict) else _NAMES_ROUTE
    return (fields, model if isinstance(model, str) else None, False,
            user if isinstance(user, str) else None)


# ── the person ──────────────────────────────────────────────────────────────


def pseudonym(key, user):
    """The pseudonym of the person `user` under `key` (bytes), or None for no person."""
    if not user:
        return None
    try:
        return hmac.new(key, user.encode("utf-8"), hashlib.sha256).hexdigest()
    except UnicodeEncodeError:
        return None


def read_pseudonym_key(path):
    """The key of the file at `path` as bytes, or None."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            key = fh.read(PSEUDONYM_KEY_MAX + 1).strip()
    except OSError:
        return None
    return key if PSEUDONYM_KEY_MIN <= len(key) <= PSEUDONYM_KEY_MAX else None


# ── the key file ────────────────────────────────────────────────────────────


class _Key:
    """A key as the class guard reads it (the part of LiteLLM's UserAPIKeyAuth it uses):
    never the master key, the actor `module-<name>` in an audit row."""

    user_role = None

    def __init__(self, module, key_id, need_classes, judged=True, transcription=False):
        self.key_alias = f"module-{module}" if module else None
        self.api_key = key_id
        self.metadata = {hooks.NEED_CLASSES_KEY: need_classes}
        self.judged = judged
        routes = LISTING_ROUTES | MODEL_ROUTES
        if not judged or (module == VOICE_MODULE and VOICE_ALIASES & set(need_classes)):
            routes |= AUDIO_ROUTES
        elif transcription:
            routes |= TRANSCRIPTION_ROUTES
        self.routes = SHARED_KEY_ROUTES if module == SHARED_KEY_MODULE else routes


def parse_keys(data):
    """Key id -> key of the bytes of a key file, or None when they are not one."""
    if len(data) > KEYS_MAX_BYTES:
        return None
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_Object)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(doc, _Object) or doc.repeated or set(doc) != _KEYS_FIELDS:
        return None
    if doc["format"] != KEYS_FORMAT or not isinstance(doc["generated_at"], str):
        return None
    entries = doc["keys"]
    if not isinstance(entries, _Object) or entries.repeated:
        return None
    keys = {}
    for key_id, entry in entries.items():
        if not hooks._TOKEN_HASH_RE.fullmatch(key_id):
            return None
        if not isinstance(entry, _Object) or entry.repeated:
            return None
        if set(entry) - {_TRANSCRIPTION} != _KEY_FIELDS:
            return None
        if entry.get(_TRANSCRIPTION, True) is not True:
            return None
        module, needs, judged = entry["module"], entry["need_classes"], entry["judged"]
        if (
            not isinstance(module, str)
            or len(module) > _MODULE_MAX
            or not _MODULE_RE.fullmatch(module)
            or not isinstance(judged, bool)
            or not isinstance(needs, _Object)
            or needs.repeated
        ):
            return None
        for alias, value in needs.items():
            if not hooks._ALIAS_RE.fullmatch(alias) or value not in hooks.DATA_CLASSES:
                return None
        keys[key_id] = _Key(module, key_id, dict(needs), judged, _TRANSCRIPTION in entry)
    return keys


# ── the decision ────────────────────────────────────────────────────────────


class Guard:
    def __init__(self, keys=KEYS_FILE, routes=hooks.ROUTES_FILE, outbox=hooks.OUTBOX_FILE,
                 halt=hooks.HALT_FILE, pseudonym_key=PSEUDONYM_KEY_FILE):
        # `outbox` is where the rows are written; the delivery that starts when the hooks
        # are loaded always reads hooks.OUTBOX_FILE.
        self._keys_file, self._outbox = keys, outbox
        self._pseudonym_key = pseudonym_key
        self._halt = hooks._PlatformHalt(halt)
        self._classes = hooks._ClassGuard(routes=routes, outbox=outbox, halt=self._halt)
        self._identity, self._keys = None, None
        # The hooks keep what they read of a file for one event loop, not for threads.
        self._lock = threading.Lock()

    def keys(self):
        """Key id -> key of the key file; None while it is missing, unreadable or
        malformed. Parsed again only when its file identity changes."""
        try:
            st = os.stat(self._keys_file, follow_symlinks=False)
        except OSError:
            self._identity, self._keys = None, None
            return None
        identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if identity != self._identity:
            keys = None
            if stat.S_ISREG(st.st_mode):
                try:
                    fd = os.open(self._keys_file, os.O_RDONLY | os.O_NOFOLLOW)
                    with os.fdopen(fd, "rb") as fh:
                        keys = parse_keys(fh.read(KEYS_MAX_BYTES + 1))
                except OSError:
                    # Not remembered: the next request tries again.
                    self._identity, self._keys = None, None
                    return None
            self._identity, self._keys = identity, keys
        return self._keys

    def _person(self, user):
        key = read_pseudonym_key(self._pseudonym_key) if user else None
        return pseudonym(key, user) if key else None

    def check(self, method, path, headers, body):
        """Returns when the request passes, with the pseudonym of the person its body
        names or None, else raises HTTPException with the answer. `path` is the request
        target as it was sent; `headers` have lower-case names, a repeated one has a list
        as its value."""
        target, path = path, path.partition("?")[0]
        with self._lock:
            asyncio.run(self._halt.async_pre_call_hook(None, None, {}, None))
            key_id = headers.get(KEY_ID_HEADER)
            key_id = key_id if isinstance(key_id, str) else None
            keys = self.keys()
            if keys is None:
                self._refuse(503, "key_file_unavailable", _Key(None, key_id, {}), headers)
            key = keys.get(key_id)
            if key is None:
                self._refuse(403, "unknown_key", _Key(None, key_id, {}), headers)
            if (method, path) not in key.routes:
                self._refuse(403, "route_refused", key, headers)
            # Anything but the one value for a caller inside counts as public, a missing
            # header and a repeated one too, and so does a request with a header of a proxy.
            if not key.judged and (headers.get(ENTRY_HEADER) != INTERNAL_ENTRY
                                   or any(h in headers for h in PROXY_HEADERS)):
                self._refuse(403, "route_refused", key, headers)
            if (method, path) in LISTING_ROUTES and not body:
                return None
            encoding = headers.get("content-encoding", "identity")
            if not isinstance(encoding, str) or encoding.lower() != "identity":
                self._refuse(400, "invalid_request", key, headers)
            # Read only for a key that may ask, and one body at a time: what reading one
            # takes beside its bytes is then held once.
            fields, model, repeated, user = read_body(path, headers.get("content-type"), body)
            # For a key that is not judged, a JSON body must be readable as well: in one
            # that is not, a field named twice would go unseen. A form is read strictly
            # and only the gateway has to take it.
            if not key.judged and not repeated and (fields is not None or path in FORM_PATHS):
                return self._person(user)
            data = {
                "model": model,
                "proxy_server_request": {
                    "url": target,
                    "headers": headers,
                    "body": fields,
                },
            }
            asyncio.run(self._classes.async_pre_call_hook(key, None, data, None))
            return self._person(user)

    def _refuse(self, status, code, key, headers):
        """A refusal before the class guard: one audit row like those of the guard."""
        correlation = hooks._correlation(headers)
        row = self._classes._row(key, None, None, code, correlation)
        try:
            hooks._Outbox(self._outbox).append(row)
        except (OSError, ValueError, KeyError, TypeError):
            _log(f"audit_unavailable ({code})")
        raise HTTPException(
            status_code=status,
            detail={"error": {"code": code, "message": MESSAGES[code]}},
            headers={hooks.CORRELATION_HEADER: correlation, hooks.ERROR_HEADER: code},
        )


# ── HTTP ────────────────────────────────────────────────────────────────────


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Seconds a connection may be silent: more than a client keeps an idle one for reuse.
    timeout = 120

    def _answer(self, status, error=None, headers=None):
        """The answer as the client gets it: no server name, no page of http.server."""
        body = b""
        if error is not None:
            # The code is also where LiteLLM puts it, for a module that reads it there.
            error = {**error, "provider_specific_fields": {"error": dict(error)}}
            body = json.dumps({"error": error}).encode("utf-8")
        self.send_response_only(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _fail(self, status, code):
        self._answer(status, {"code": code, "message": MESSAGES[code]},
                     {hooks.ERROR_HEADER: code})

    def _body(self):
        """The whole body, or None after the refusal of one that cannot be taken. It is
        read before every other answer: unread data would reset the connection, and the
        client would see the gateway's own refusal instead."""
        lengths = self.headers.get_all("content-length") or ["0"]
        partial = self.headers.get_all(PARTIAL_HEADER) or []
        chunked = self.headers.get("transfer-encoding") is not None
        length = lengths[0].strip()
        if chunked or len(lengths) > 1 or not (length.isascii() and length.isdigit()):
            status, code = 400, "invalid_request"
        elif len(length) > 12 or int(length) > MAX_BODY_BYTES:
            status, code = 413, "request_too_large"
        else:
            body = self.rfile.read(int(length))
            if len(body) == int(length) and all(value == "false" for value in partial):
                return body
            status, code = 400, "invalid_request"
        self.close_connection = True
        _log(code)
        self._fail(status, code)
        return None

    def _check(self):
        try:
            body = self._body()
            if body is None:
                return
            headers = {}
            for name in self.headers.keys():
                values = self.headers.get_all(name)
                headers[name.lower()] = values[0] if len(values) == 1 else values
            # Not self.path: http.server reads a leading `//` there as `/`. Not split():
            # that drops a byte such as 0x85 from the end of the target.
            target = self.requestline.split(" ")[1]
            try:
                person = self.server.guard.check(self.command, target, headers, body)
            except HTTPException as refusal:
                self._answer(refusal.status_code, refusal.detail["error"], refusal.headers)
            else:
                self._answer(200, headers={PERSON_HEADER: person} if person else None)
        except Exception as error:  # noqa: BLE001 - whatever fails, the request is refused
            _log(f"guard_unavailable ({type(error).__name__})")
            self.close_connection = True
            self._fail(503, "guard_unavailable")

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _check

    def send_error(self, code, message=None, explain=None):
        """What http.server refuses itself (a bad request line, an unknown method)."""
        self.close_connection = True
        self._fail(code, "invalid_request")

    def log_message(self, format, *args):
        """No request line: a path or a query may hold what a person wrote."""


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # One check per request of the gateway: more than the five the standard library takes.
    request_queue_size = 128

    def __init__(self, address, guard):
        super().__init__(address, _Handler)
        self.guard = guard

    def handle_error(self, request, client_address):
        _log(f"connection_failed ({sys.exc_info()[0].__name__})")


def bind_address():
    return os.environ.get(BIND_ENV) or "0.0.0.0"


def main():
    address = bind_address()
    with Server((address, PORT), Guard()) as server:
        _log(f"listening on {address} port {PORT}")
        server.serve_forever()


if __name__ == "__main__":
    main()

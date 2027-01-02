# ═══════════════════════════════════════════════════════════════════════════
# papAIa — LiteLLM · Proxy hooks
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════
# Mounted read-only next to /app/config.yaml and registered under
# litellm_settings.callbacks (LiteLLM resolves `papaia_hooks.<name>` against
# the config file's directory).
#
# Four hooks. The first: a deployment marked `model_info: {discoverable: false}` disappears
# from the model listings (`/v1/models`, `/model/info`, ...) for EVERY key.
# LiteLLM's own `discoverable` flag spares keys with an admin view, and the
# one key this stack hands out to LibreChat aliases the master key — without
# this hook the non-chat routes (the voice profile's voice-stt/voice-tts)
# would appear as selectable chat models in every user's model menu and fail
# on first use. Hiding is presentation-only: a hidden route stays callable.
#
# The second: while the platform halt is active (docs/halt.md), every request of
# every key is refused before it reaches a model, chat included. The halt file
# lives in the folder mounted read-only at /run/papaia-halt; it is checked with
# one stat call per request and parsed again only when it changed. A file that
# cannot be read or does not match the format counts as an active halt; no file
# is no halt. A missing folder (the mount is gone) counts as active too.
#
# The third, the class guard (ADR 0031, docs/model-gateway.md): every model call made with
# a key other than the master key is judged before LiteLLM routes it. The request class
# is the header x-papaia-data-class (one value of the kit scale), otherwise the class the
# module declared for the alias (key metadata papaia_need_classes), otherwise the highest
# class; the route class is the alias's class in the route file the core renders
# (/app/model-routes.json, read again when its file identity changes). A request above
# either is refused (403 class_exceeded), a malformed header too (400
# invalid_data_class), and every module call while the route data is missing or does not
# name the alias (503 route_class_unknown). The route is the one the configuration gives
# the alias: a request whose body names a routing field (ROUTING_FIELDS: fallbacks, router
# settings, another endpoint, provider or deployment) or the model a second time, or whose
# query string names the model or such a field, is refused (400 routing_field_refused).
# The pinned LiteLLM hands the request headers to the hook as
# data["proxy_server_request"]["headers"], a dict with lower-case names that it builds
# from the HTTP request itself (fields of the body cannot set it), and the body as the
# caller sent it as data["proxy_server_request"]["body"], taken before it adds the router
# settings of a key or a team to the request. The guard reads the alias, that one header,
# the names of the body's fields and the key's alias and metadata; it never reads, logs or
# stores message content. Each refusal is one papaia.audit/1 row in the gateway's own
# outbox (/run/papaia-audit/litellm.jsonl, source_seq counted in litellm.seq next to it);
# a row that cannot be written leaves the request refused.
#
# The outbox is delivered to papaia-audit (docs/audit.md) by one thread of the gateway,
# started when this module is loaded inside the gateway (PAPAIA_AUDIT_URL is set): the
# gateway is the audit source `litellm`, with the client certificate of the ingest CA
# mounted read-only at /run/papaia/audit. Rows go in source_seq order, at most 500 per
# call, over mutual TLS, and leave the outbox only after papaia-audit acknowledged them,
# as the platform kit's audit writer does. The thread holds a lock on the outbox, so a
# second worker process delivers nothing twice; it logs reason codes and counts only.
#
# A row papaia-audit refuses as invalid (422 audit.invalid_submission) would otherwise
# hold every later row for good: the chain of the source must stay gapless. The delivery
# moves such a row to the quarantine next to the outbox
# (/run/papaia-audit/litellm.quarantine.jsonl: the line, its SHA-256 and a marker row) and
# sends the marker in its place under the same source_seq, a schema-valid row that names
# the refusal and the hash of the refused line, never its content. The outbox is not
# rewritten; `papaia-ctl doctor` warns while the quarantine holds a line. A refusal that
# may be papaia-audit's fault rather than the row's never quarantines: 422
# audit.unsupported_format (a papaia-audit older than the row's format) holds the rows, as
# do a running upgrade (the write lock in the state folder) and more than
# QUARANTINE_LIMIT quarantines within QUARANTINE_WINDOW seconds or a full quarantine,
# which say that something other than one bad row is wrong.
#
# The fourth, the memory (docs/adr/0052), runs before the halt and the class guard: it takes
# the access token a person's chat sent along (header x-papaia-person-token) out of every
# place LiteLLM copied the request headers to, so that also a request refused afterwards
# carries it nowhere. While the profile `memory` is on (its key file exists) it then asks
# that service for the block of the person and adds it to the system message. The class it
# asks with is the lowest of the alias and of every model LiteLLM may fall back to;
# papaia-memory leaves out what is above it. No answer means no memory, never a refused
# request. What the person just wrote goes to the same service to learn from, beside the
# request and without a wait.

import asyncio
import base64
import bisect
import calendar
import copy
import fcntl
import hashlib
import hmac
import http.client
import json
import os
import random
import re
import secrets
import ssl
import stat
import sys
import threading
import time
import uuid
from urllib.parse import unquote_plus, urlsplit

from litellm.integrations.custom_logger import CustomLogger

HALT_FILE = "/run/papaia-halt/halt.json"
# The write lock of a staged upgrade (tools/lib/upgrade_stages.py), in the same folder.
WRITE_LOCK_FILE = "/run/papaia-halt/write-lock.json"
HALT_MESSAGE = (
    "Die Plattform ist durch einen Not-Halt angehalten. "
    "The platform is stopped by an emergency halt."
)
_HALT_FIELDS = {"active", "since", "reason", "by"}
_HALT_MAX_BYTES = 4096


def halt_active(data):
    """Whether the bytes of a halt file mean an active halt (fails closed)."""
    if len(data) > _HALT_MAX_BYTES:
        return True
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return True
    if not isinstance(doc, dict) or set(doc) != _HALT_FIELDS:
        return True
    since, reason, by = doc["since"], doc["reason"], doc["by"]
    if isinstance(since, bool) or not isinstance(since, int) or since < 0:
        return True
    if not isinstance(reason, str) or len(reason) > 500:
        return True
    if not isinstance(by, str) or not 0 < len(by) <= 255:
        return True
    return doc["active"] is not False


class _HideUndiscoverableModels(CustomLogger):
    async def async_filter_listed_models(self, user_api_key_dict, model_names):
        try:
            from litellm.proxy.proxy_server import llm_router

            if llm_router is None:
                return model_names
            kept = []
            for name in model_names:
                deployments = llm_router.get_model_list(model_name=name) or ()
                if deployments and all(
                    (deployment.get("model_info") or {}).get("discoverable") is False
                    for deployment in deployments
                ):
                    continue
                kept.append(name)
            return kept
        except Exception:  # noqa: BLE001 — a broken filter must never break the listing
            return model_names


papaia_listing_filter = _HideUndiscoverableModels()


class _PlatformHalt(CustomLogger):
    def __init__(self, path=HALT_FILE):
        super().__init__()
        self._path = path
        self._key = None
        self._active = True

    def halted(self):
        try:
            st = os.stat(self._path, follow_symlinks=False)
        except FileNotFoundError:
            self._key = None
            return not os.path.isdir(os.path.dirname(self._path))
        except OSError:
            self._key = None
            return True
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if key != self._key:
            try:
                fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as fh:
                    regular = stat.S_ISREG(os.fstat(fh.fileno()).st_mode)
                    self._active = not regular or halt_active(fh.read(_HALT_MAX_BYTES + 1))
            except OSError:
                self._active = True
            self._key = key
        return self._active

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if self.halted():
            _refuse_halted()
        return data


def _refuse_halted():
    from fastapi import HTTPException

    raise HTTPException(
        status_code=503,
        detail={"error": {"code": "platform_halt", "message": HALT_MESSAGE}},
    )


papaia_platform_halt = _PlatformHalt()


# ── the class guard ─────────────────────────────────────────────────────────

ROUTES_FILE = "/app/model-routes.json"
OUTBOX_FILE = "/run/papaia-audit/litellm.jsonl"
ROUTES_FORMAT = "papaia.model-routes/1"
ROUTES_MAX_BYTES = 256 * 1024
# The data classes of the platform kit, lowest first (PLT-06).
DATA_CLASSES = (
    "public",
    "internal",
    "partner_contact",
    "personal",
    "employee",
    "confidential",
    "special",
    "professional_secret",
)
_RANK = {name: rank for rank, name in enumerate(DATA_CLASSES)}
HIGHEST_CLASS = DATA_CLASSES[-1]
CLASS_HEADER = "x-papaia-data-class"
CORRELATION_HEADER = "x-papaia-correlation-id"
ERROR_HEADER = "x-papaia-error-code"
NEED_CLASSES_KEY = "papaia_need_classes"
# Body fields that name where a request goes: LiteLLM's fallback lists in every form, its
# per-request router settings, a mirror model, another endpoint, provider or region, a
# deployment, a model id or a router of the caller's own. The route of a request is the one the
# configuration gives its model name, so a virtual key names none of them. The pinned
# LiteLLM refuses some of them itself by default; a setting of a layer may lift that.
ROUTING_FIELDS = (
    "fallbacks",
    "context_window_fallbacks",
    "content_policy_fallbacks",
    "context_window_fallback_dict",
    "silent_model",
    "router_settings_override",
    "user_config",
    "model_list",
    "api_base",
    "base_url",
    "custom_llm_provider",
    "specific_deployment",
    "deployment_id",
    "model_id",
    "aws_region_name",
    "region_name",
    "watsonx_region_name",
    "watsonx_region",
    "azure",
    "use_litellm_proxy",
    "text_completion",
    "prompt_id",
    "litellm_credential_name",
    "backend",
    "extra_headers",
    "organization",
)
# Fields of a caller's body the pinned LiteLLM leaves out of the snapshot of the body: a
# credential and HTTP headers of the caller's own. It lists the ones the body named.
SENT_APART_FIELDS = ("api_key", "headers", "provider_specific_header")
# A body field whose entries a provider may add to what it sends.
_NESTED_FIELDS = "extra_body"
_CLASS_MAX = 32
_ROUTE_FIELDS = {"format", "generated_at", "routes"}
# A model name of the gateway, the pattern of tools/lib/model_routes.py (ALIAS_RE): the
# shipped papaia-<purpose> aliases and the names the operator adds; never `*`.
_ALIAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_STAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_TOKEN_HASH_RE = re.compile(r"[0-9a-f]{64}")
# The actor of an audit row (papaia.audit/1 client_id, which also fits subject).
_ACTOR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CORRELATION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
# A correlation id shaped like a prefixed key is replaced (papaia.audit/1, token_free).
_KEY_SHAPED_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20}|glpat-[A-Za-z0-9_-]{20}|"
    r"xox[abeprs]-[A-Za-z0-9-]{10}|AKIA[0-9A-Z]{16})"
)
# A model name the client sent is written as object id only when it is not shaped like a
# credential (papaia.audit/1 token_free); otherwise the row names `unknown`.
_TOKEN_SHAPED_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{0,256}\.|[Bb][Ee][Aa][Rr][Ee][Rr][ \t]|-----BEGIN|"
    r"(?:^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20}|gh[opusr]_[A-Za-z0-9]{20}|"
    r"github_pat_[A-Za-z0-9_]{20}|glpat-[A-Za-z0-9_-]{20}|xox[abeprs]-[A-Za-z0-9-]{10}|"
    r"AKIA[0-9A-Z]{16})"
)
AUDIT_WRITER = "litellm/class-guard"
# The actor of a key without a usable key_alias (papaia.audit/1 requires sub, azp and
# service_account in a service operation row): the fixed name and 16 hex digits of a
# domain-separated SHA-256 of LiteLLM's token hash, so the rows of one such key stay
# together. The token hash itself is never written: it may act as a credential.
FALLBACK_ACTOR = "unidentified-key"
_ACTOR_DOMAIN = b"papaia.audit-actor/1\x00"
CLASS_MESSAGES = {
    "class_exceeded": (
        "Die Datenklasse der Anfrage liegt über der Klasse der Modell-Route. "
        "The data class of the request is above the class of the model route."
    ),
    "invalid_data_class": (
        "Der Kopf x-papaia-data-class ist ungültig. "
        "The header x-papaia-data-class is invalid."
    ),
    "route_class_unknown": (
        "Die Datenklasse der Modell-Route ist unbekannt. "
        "The data class of the model route is unknown."
    ),
    "routing_field_refused": (
        "Die Anfrage darf das Routing nicht selbst bestimmen. "
        "The request may not choose its own routing."
    ),
}
_STATUS = {
    "class_exceeded": 403,
    "invalid_data_class": 400,
    "route_class_unknown": 503,
    "routing_field_refused": 400,
}


def parse_routes(data):
    """Alias -> class of the bytes of a route file, or None when they are not one."""
    if len(data) > ROUTES_MAX_BYTES:
        return None
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(doc, dict) or set(doc) != _ROUTE_FIELDS:
        return None
    if doc["format"] != ROUTES_FORMAT:
        return None
    stamp = doc["generated_at"]
    if not isinstance(stamp, str) or not _STAMP_RE.fullmatch(stamp):
        return None
    routes = doc["routes"]
    if not isinstance(routes, dict):
        return None
    for alias, value in routes.items():
        if not _ALIAS_RE.fullmatch(alias) or not isinstance(value, str) or value not in _RANK:
            return None
    return dict(routes)


def _header_class(headers):
    """(present, class): the class the header names; ValueError when it is malformed."""
    found = [name for name in headers if isinstance(name, str) and name.lower() == CLASS_HEADER]
    if not found:
        return False, None
    if len(found) > 1:
        raise ValueError("repeated")
    value = headers[found[0]]
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= _CLASS_MAX
        or not value.isascii()
        or value not in _RANK
    ):
        raise ValueError("malformed")
    return True, value


def _declared_class(metadata, alias):
    """The class the module declared for the alias; the highest class without one."""
    needs = metadata.get(NEED_CLASSES_KEY) if isinstance(metadata, dict) else None
    value = needs.get(alias) if isinstance(needs, dict) and isinstance(alias, str) else None
    return value if isinstance(value, str) and value in _RANK else HIGHEST_CLASS


def _routing_fields(request):
    """Whether the body the caller sent names a routing field (ROUTING_FIELDS), with any
    value. Read from the snapshot of the body, not from `data`, where LiteLLM puts the
    router settings of a key or a team itself; without that snapshot the request counts as
    naming one."""
    body = request.get("body") if isinstance(request, dict) else None
    if not isinstance(body, dict) or _query_names_route(request.get("url")):
        return True
    return bool(request.get("credential_fields")) or _names_route(body)


def _query_names_route(url):
    """Whether the query of the request names the model or a routing field. The whole address
    is split at every `?`, `&` and `#`, whatever stands before the path."""
    if not isinstance(url, str):
        return True
    for part in re.split(r"[?&#]", url)[1:]:
        name = unquote_plus(part.partition("=")[0]).casefold()
        if name == "model" or name in ROUTING_FIELDS or name in SENT_APART_FIELDS:
            return True
    return False


def _names_route(fields, nested=False):
    """Names are compared without case, as a backend may read them. The model has one
    place, the field `model` of the body itself; `extra_body` names neither it nor a
    routing field, and is an object."""
    for name, value in fields.items():
        folded = name.casefold() if isinstance(name, str) else ""
        if folded in ROUTING_FIELDS or folded in SENT_APART_FIELDS:
            return True
        if folded == "model" and (nested or name != "model"):
            return True
        if folded == _NESTED_FIELDS and value is not None:
            if nested or not isinstance(value, dict) or _names_route(value, nested=True):
                return True
    return False


def _is_master(user_api_key_dict):
    """The gateway's master key. The pinned LiteLLM shows it with the role proxy_admin,
    no key alias and a fixed marker instead of a key hash; every virtual key carries the
    SHA-256 of the key, so a virtual key of an admin user is judged like any other."""
    role = getattr(user_api_key_dict, "user_role", None)
    role = getattr(role, "value", role)
    api_key = getattr(user_api_key_dict, "api_key", None)
    return (
        role == "proxy_admin"
        and getattr(user_api_key_dict, "key_alias", None) is None
        and isinstance(api_key, str)
        and not _TOKEN_HASH_RE.fullmatch(api_key)
    )


def _correlation(headers):
    value = headers.get(CORRELATION_HEADER)
    if (
        isinstance(value, str)
        and _CORRELATION_RE.fullmatch(value)
        and not _KEY_SHAPED_RE.search(value)
    ):
        return value
    return _new_correlation()


def _now():
    """The time of a row: UTC with milliseconds (papaia.audit/1)."""
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now))
    return f"{stamp}.{int(now % 1 * 1000):03d}Z"


def _new_correlation():
    """A UUIDv7 (RFC 9562)."""
    millis = time.time_ns() // 1_000_000 & ((1 << 48) - 1)
    rand = int.from_bytes(os.urandom(10), "big")
    value = (
        millis << 80 | 0x7 << 76 | (rand >> 68 & 0xFFF) << 64 | 0b10 << 62 | rand & ((1 << 62) - 1)
    )
    return str(uuid.UUID(int=value))


def _log(reason):
    print(f"papaia_class_guard: {reason}", file=sys.stderr, flush=True)


def _actor(user_api_key_dict):
    """The key alias as the actor of a row; for a key without a usable one (none, or not
    an identifier papaia.audit/1 takes) FALLBACK_ACTOR with a digest of the key."""
    alias = getattr(user_api_key_dict, "key_alias", None)
    if isinstance(alias, str) and _ACTOR_RE.fullmatch(alias) and not _KEY_SHAPED_RE.search(alias):
        return alias
    token = getattr(user_api_key_dict, "api_key", None)
    if not isinstance(token, str) or not token:
        return FALLBACK_ACTOR
    digest = hashlib.sha256(_ACTOR_DOMAIN + token.encode("utf-8", "replace")).hexdigest()
    return f"{FALLBACK_ACTOR}:{digest[:16]}"


class _Outbox:
    """papaia.audit/1 rows of the gateway, one JSON line each (submission form). The
    counter of source_seq lives in a file of its own next to the outbox, so it outlives an
    outbox that was delivered and emptied; both are locked (flock on the counter) while a
    row is appended, so two workers never reuse a number."""

    def __init__(self, path):
        self.path = path
        self.seq_path = os.path.join(os.path.dirname(path), "litellm.seq")

    def _last_seq(self):
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            fh.seek(max(0, size - 65536))
            lines = [line for line in fh.read().splitlines() if line.strip()]
        if not lines:
            return 0
        seq = json.loads(lines[-1])["source_seq"]
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ValueError("source_seq")
        return seq

    def append(self, row):
        fd = os.open(self.seq_path, os.O_RDWR | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            raw = os.pread(fd, 32, 0).decode("ascii").strip()
            if raw and not raw.isdigit():
                raise ValueError("counter")
            seq = max(int(raw or 0), self._last_seq()) + 1
            line = json.dumps({**row, "source_seq": seq}, sort_keys=True) + "\n"
            out = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            try:
                os.write(out, line.encode("utf-8"))
                os.fsync(out)
            finally:
                os.close(out)
            os.ftruncate(fd, 0)
            os.pwrite(fd, f"{seq}\n".encode("ascii"), 0)
            os.fsync(fd)
        finally:
            os.close(fd)  # releases the lock


class _ClassGuard(CustomLogger):
    def __init__(self, routes=ROUTES_FILE, outbox=OUTBOX_FILE, halt=None):
        super().__init__()
        self._routes = routes
        self._outbox = outbox
        self._halt = halt if halt is not None else papaia_platform_halt
        self._key = None
        self._classes = None

    def route_classes(self):
        """Alias -> class of the route file; None while it is missing, unreadable or
        malformed. Parsed again only when its file identity changes."""
        try:
            st = os.stat(self._routes, follow_symlinks=False)
        except OSError:
            self._key, self._classes = None, None
            return None
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if key != self._key:
            classes = None
            if stat.S_ISREG(st.st_mode):
                try:
                    fd = os.open(self._routes, os.O_RDONLY | os.O_NOFOLLOW)
                    with os.fdopen(fd, "rb") as fh:
                        classes = parse_routes(fh.read(ROUTES_MAX_BYTES + 1))
                except OSError:
                    classes = None
            self._key, self._classes = key, classes
        return self._classes

    def judge(self, user_api_key_dict, data):
        """None when the request passes, else (code, request class or None)."""
        request = data.get("proxy_server_request") if isinstance(data, dict) else None
        headers = request.get("headers") if isinstance(request, dict) else None
        headers = headers if isinstance(headers, dict) else {}
        alias = data.get("model") if isinstance(data, dict) else None
        try:
            named, header = _header_class(headers)
        except ValueError:
            return "invalid_data_class", None
        declared = _declared_class(getattr(user_api_key_dict, "metadata", None), alias)
        requested = header if named else declared
        if _routing_fields(request):
            return "routing_field_refused", requested
        routes = self.route_classes()
        route = routes.get(alias) if routes is not None and isinstance(alias, str) else None
        if route is None:
            return "route_class_unknown", requested
        if _RANK[requested] > _RANK[declared] or _RANK[requested] > _RANK[route]:
            return "class_exceeded", requested
        return None

    def _row(self, user_api_key_dict, alias, data_class, code, correlation):
        actor = _actor(user_api_key_dict)
        if (
            not isinstance(alias, str)
            or not _ALIAS_RE.fullmatch(alias)
            or _TOKEN_SHAPED_RE.search(alias)
        ):
            alias = "unknown"
        return {
            "format": "papaia.audit/1",
            "time": _now(),
            "correlation_id": correlation,
            "writer": AUDIT_WRITER,
            "role": "server",
            "sub": actor,
            "identity_kind": "service",
            "service_account": actor,
            "azp": actor,
            "aud": None,
            "catalog_id": "litellm.model_request",
            "operation": "model.request",
            "effect": "check",
            "object_ref": {"type": "model_alias", "id": alias},
            "data_class": data_class,
            "result": "denied",
            "error_code": code,
            "detail": None,
            "event": "operation",
        }

    def passes(self, user_api_key_dict, data):
        """Whether the platform halt and this guard let the request pass. Writes nothing."""
        return not self._halt.halted() and (
            _is_master(user_api_key_dict) or self.judge(user_api_key_dict, data) is None)

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if self._halt.halted():
            _refuse_halted()
        if _is_master(user_api_key_dict):
            return data
        verdict = self.judge(user_api_key_dict, data)
        if verdict is None:
            return data
        code, data_class = verdict
        request = data.get("proxy_server_request") if isinstance(data, dict) else None
        headers = request.get("headers") if isinstance(request, dict) else None
        correlation = _correlation(headers if isinstance(headers, dict) else {})
        alias = data.get("model") if isinstance(data, dict) else None
        try:
            _Outbox(self._outbox).append(
                self._row(user_api_key_dict, alias, data_class, code, correlation)
            )
        except (OSError, ValueError, KeyError, TypeError):
            _log(f"audit_unavailable ({code})")
        from fastapi import HTTPException

        raise HTTPException(
            status_code=_STATUS[code],
            detail={"error": {"code": code, "message": CLASS_MESSAGES[code]}},
            headers={CORRELATION_HEADER: correlation, ERROR_HEADER: code},
        )


papaia_class_guard = _ClassGuard()


# ── memory ──────────────────────────────────────────────────────────────────

MEMORY_URL_ENV = "PAPAIA_MEMORY_URL"
MEMORY_KEY_FILE = "/run/papaia-memory/gateway-key"
# What a module proves itself with, next to the key above. The chat hands the token of the
# person to its tool servers too, and some of them hold a key of this gateway: the token
# counts only together with this value, which no tool server receives. Each module has a key of
# its own, and the token has to be one of its own client: module -> (key file, client).
MODULES = {"chat": ("chat-key", "librechat"), "work": ("work-key", "papaia-work")}
MODULE_KEY_HEADER = "x-papaia-module-key"
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_TOKEN_MAX = 8192
PERSON_TOKEN_HEADER = "x-papaia-person-token"
# The conversation the chat names, kept with a learned entry as where it comes from.
CONVERSATION_HEADER = "x-papaia-conversation"
# A module whose request has no person behind it (an automation, an app) asks for what the
# company keeps, and for nothing else: `x-papaia-memory: company`. Who asks is told by the key
# LiteLLM checked, never by the request: papaia-ctl lists a digest of the id of every key it
# made for a module (tools/lib/memory_profile.py), and a key somebody else made is on no list,
# whatever its name says.
MEMORY_HEADER = "x-papaia-memory"
COMPANY = "company"
MODULE_KEYS_FILE = "modules.json"
MODULE_KEYS_FORMAT = "papaia.memory-modules/1"
_MODULE_KEY_DOMAIN = b"papaia.memory-module/1\x00"
MEMORY_TIMEOUT = 1.0
# After a failure the service is left alone for this long: an outage costs one request its
# timeout, not every request.
MEMORY_PAUSE = 5.0
MEMORY_MAX_BYTES = 1024 * 1024
# How much memory a request carries: a quarter of what its model reads, about three characters
# a token. The size is `model_info.papaia_context` of the route (docs/model-gateway.md); while
# a route on the way names none, the service sends what every model takes.
MEMORY_CHARS_PER_TOKEN = 0.75
MEMORY_MOST_ROOM = 50_000
# Chat completions only; every other call has no messages the block belongs to.
MEMORY_CALLS = ("completion", "acompletion")
# Learning: the longest message handed on, how many hand-overs may be under way, and how
# long a message counts as handed on already (a repeated answer, the title of the chat).
LEARN_MAX_CHARS = 4000
LEARN_PENDING = 32
LEARN_AGAIN = 120.0
LEARN_TIMEOUT = 5.0
# The alias papaia-memory asks while it learns (MEMORY_MODEL of its compose service).
LEARN_ALIAS = "papaia-structured"
# No entry is rated above this, so a model of this class or higher may be told every one.
HIGHEST_ENTRY_CLASS = "confidential"
# Routes that hold no conversation of a person: their class says nothing about what an earlier
# answer was told.
_NO_CONVERSATION = frozenset(
    {LEARN_ALIAS, "papaia-embed", "papaia-rerank", "voice-stt", "voice-tts"})
# In the place of an earlier answer that cannot be checked.
LEFT_OUT = (
    "[Frühere Antwort ausgelassen: Das Gedächtnis ist nicht erreichbar. / "
    "Earlier answer left out: the memory cannot be reached.]")
# The request for the title of a conversation repeats what the person wrote.
_TITLE_RE = re.compile(
    r"\s*((write|provide|generate|create|analyze|detect)\b[^\n]{0,200}\b(title|conversation)"
    # An overlay may ask in German; "Schreibe einen Titel für mein Buch" is a person's wish.
    r"|(schreib|erstell|erzeug|generier|formulier|gib|nenn)e?\b[^\n]{0,120}\b(titel|überschrift)\b"
    r"[^\n]{0,80}\b(unterhaltung|gespräche?s?|konversation|chats?))\b", re.IGNORECASE)
_FALLBACK_LISTS = ("fallbacks", "context_window_fallbacks", "content_policy_fallbacks")
# What a person or a model wrote; no header is copied there, and it may be large.
_CONTENT_FIELDS = ("messages", "input", "tools", "prompt")


def _memory_log(reason):
    print(f"papaia memory: {reason}", file=sys.stderr, flush=True)


def take_header(data, name):
    """Remove the header everywhere below `data` and return its value, or None. Two
    different values are no value: then nobody can say whose request this is."""
    found, seen, todo = set(), set(), [data]
    while todo:
        node = todo.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, dict):
            for key in list(node):
                raw = key.decode("latin-1") if isinstance(key, bytes) else key
                if isinstance(raw, str) and raw.lower() == name \
                        and isinstance(node[key], (str, bytes)):
                    value = node.pop(key)
                    found.add(value.decode("latin-1") if isinstance(value, bytes) else value)
                elif key not in _CONTENT_FIELDS:
                    todo.append(node[key])
        elif isinstance(node, (list, tuple, set)):
            todo.extend(node)
        elif type(node).__module__.split(".")[0] in ("litellm", "pydantic"):
            todo.extend(vars(node).values() if hasattr(node, "__dict__") else ())
    return found.pop() if len(found) == 1 else None


def sent_header(data, name):
    """The header of the request itself, never a value from its body. Read before
    take_header takes every copy away."""
    request = data.get("proxy_server_request")
    headers = request.get("headers") if isinstance(request, dict) else None
    values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == name] \
        if isinstance(headers, dict) else []
    return values[0].strip() if len(values) == 1 and isinstance(values[0], str) else ""


def _bare(name):
    # LiteLLM finds a fallback also without the provider in front of the name.
    return name.split("/", 1)[-1]


def reachable_models(alias, router):
    """The alias and every model name LiteLLM may fall back to from it, or None when that
    cannot be told."""
    if not isinstance(alias, str):
        return None
    models, todo = set(), [alias]
    lists = [getattr(router, name, None) or [] for name in _FALLBACK_LISTS]
    while todo:
        name = todo.pop()
        if name in models:
            continue
        models.add(name)
        for entries in lists:
            for entry in entries:
                if not isinstance(entry, dict):
                    return None
                for source, targets in entry.items():
                    if not isinstance(source, str):
                        return None
                    if source != "*" and _bare(source) != _bare(name):
                        continue
                    if not isinstance(targets, list) or not all(
                        isinstance(target, str) for target in targets
                    ):
                        return None
                    todo.extend(targets)
    return models


# ── tools ──
# A model that knows something writes it into the calls of its tools: "moving companies"
# became "moving companies Linz" in a web search, because the memory knew of the move. So a
# call that would tell a tool more than its class allows is thrown away and made again by a
# request that never held those entries. The answers keep the memory, the calls do not.
TOOLS_FILE = "tools.json"
TOOLS_FORMAT = "papaia.memory-tools/1"
# What nobody described may leave the house.
OUTSIDE = "public"
_NOT_CALLED = "(Tool nicht aufgerufen / tool not called)"
# Without the memory the model may find that it cannot call the tool: "I do not know where you
# are moving". The person would read that as an answer, and it is wrong. Then the model that
# knows says what the tool would need, and she writes it herself if the tool may know it.
_ASK_HER = (
    "A tool was not called: the call would have carried something from [MEMORY] to a service "
    "outside this installation. No tool can be called now. Tell the person briefly, in their "
    "language, which detail from [MEMORY] the call needs, and that they can write that detail "
    "itself in their next message if the service may know it; a yes alone is not enough. Do "
    "not claim that you do not know it. If no "
    "such detail is needed, answer as well as you can without the tool."
)
_MCP = "_mcp_"
_HELD_KEY = "papaia_memory_call"
_HELD_MAX = 2000
_HELD_SECONDS = 1800.0
_AGAIN_FIELDS = (
    "model", "tools", "tool_choice", "parallel_tool_calls", "temperature", "top_p", "top_k",
    "max_tokens", "max_completion_tokens", "stop", "seed", "frequency_penalty",
    "presence_penalty", "reasoning_effort", "chat_template_kwargs", "extra_body",
    "stream_options", "user", "timeout", "response_format",
)
_WORD_RE = re.compile(r"[^\W_]{4,}|\d{2,}")
_SENTENCE_RE = re.compile(r"[^.!?\n]*(?:[.!?]+(?=\s|$)|\n|$)")


def token_client(token):
    """The client a token names, unchecked; None when it names none."""
    try:
        body = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return claims.get("azp")
    except (IndexError, ValueError, AttributeError):
        return None


def _flat(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))


def _server_of(name, module, servers):
    """The class of the server a tool belongs to, by the names the module gives its tools:
    `<tool>_mcp_<server>` in the chat, `<server>__<tool>` in the workplace."""
    if module == "work":
        server = name.split("__", 1)[0] if "__" in name else None
    else:
        server = _flat(name.rsplit(_MCP, 1)[1]) if _MCP in name else None
    return {_flat(k): v for k, v in servers.items()}.get(server)


def tool_class(name, table, module="chat"):
    """The class of what a tool may be told. Unknown tools may be told public things only."""
    table = table.get("modules", {}).get(module) if isinstance(table, dict) else None
    if not isinstance(name, str) or not isinstance(table, dict):
        return OUTSIDE
    tools, servers = table.get("tools"), table.get("servers")
    found = tools.get(name) if isinstance(tools, dict) else None
    if found is None and isinstance(servers, dict):
        found = _server_of(name, module, servers)
    return found if isinstance(found, str) and found in _RANK else OUTSIDE


def offered_tools(data):
    """The names of the functions the request offers; an unreadable one is None."""
    names = []
    for tool in data.get("tools") or []:
        body = tool.get("function") if isinstance(tool, dict) else None
        names.append(body.get("name") if isinstance(body, dict) else None)
    for tool in data.get("functions") or []:
        names.append(tool.get("name") if isinstance(tool, dict) else None)
    return names


def _words(text):
    return {w.casefold() for w in _WORD_RE.findall(text)}


def _texts(message):
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p["text"] for p in content
                         if isinstance(p, dict) and isinstance(p.get("text"), str))
    return ""


def _decoded(arguments):
    """The arguments of a call as their words read: without the escapes of JSON."""
    try:
        return json.dumps(json.loads(arguments), ensure_ascii=False)
    except (ValueError, RecursionError):
        return arguments


def without_memory(messages, block, low):
    """The conversation as a request may see it that must not learn what `block` holds beyond
    `low`. An earlier answer may repeat the memory: its sentences with a word only the memory
    could have brought are left out, and so are the arguments of an earlier call with one."""
    known = " ".join(_texts(m) for m in messages
                     if isinstance(m, dict) and m.get("role") != "assistant") + " " + low
    secret = "\n".join(line for line in block.splitlines() if line not in low.splitlines())
    stems = {w[:7] for w in _words(secret) - _words(known)}
    out = _without(messages, lambda text: any(w[:7] in stems for w in _words(text)))
    return add_block(out, low) if low else out


# Words of four letters and more that say nothing about whose entry a sentence repeats.
_FILLER = frozenset(w[:7] for w in (
    "aber alle allen aller alles also auch beim bitte damit dann dass deine dein denn diese diesem "
    "diesen dieser dieses doch durch eine einem einen einer eines etwa gegen gibt haben hier ihre "
    "ihrem ihren ihrer immer jede jedem jeden jeder jedes kann kein keine keinen können liegt mehr "
    "mein meine möchte muss müssen nach nicht noch nur oder ohne schon sein seine sich sind soll "
    "sollen sowie über unser unsere unserem unseren unserer unter viel wenn werden wird wurde "
    "zwischen about after also always been before does each every from have into more most must "
    "never only other over same should some such than that their them then there these they this "
    "those through under want wants were what when where which while will with would your").split())


def without_higher(messages, high, low):
    """The conversation for a model that may know the entries of `low` and not the others of
    `high`: a person may go on with another model, and an earlier answer may repeat what the
    first one was told. This looks at every conversation on such a route, so one word in common
    is not enough: a sentence is left out when it has two words of one entry that nobody else
    said (one, when the entry has no more than two), or nothing but words of it ("912 euros").
    An entry told in other words is not recognised."""
    known = " ".join(_texts(m) for m in messages
                     if isinstance(m, dict) and m.get("role") != "assistant") + " " + low
    said = {w[:7] for w in _words(known)} | _FILLER
    kept = set(low.splitlines())
    entries = [found for line in high.splitlines() if line.startswith("- (") and line not in kept
               if (found := {w[:7] for w in _words(line.split(") ", 1)[-1])} - said)]

    def telling(text):
        words = {w[:7] for w in _words(text)}
        return any(len(words & entry) > (len(entry) > 2)
                   or (words & entry and words <= entry | said) for entry in entries)

    return _without(messages, telling)


def _left_out(messages):
    """The conversation without what was answered before the person's last message: each such
    answer is replaced by a note, and the arguments of its calls are emptied."""
    last = max((i for i, m in enumerate(messages)
                if isinstance(m, dict) and m.get("role") == "user"), default=0)
    out = _without(messages[:last], lambda _: True)
    for before, after in zip(messages[:last], out, strict=True):
        if isinstance(after, dict) and after.get("role") == "assistant" and _texts(before):
            after["content"] = LEFT_OUT
    return out + messages[last:]


def _without(messages, telling):
    """The conversation without the sentences of earlier answers, and the arguments of earlier
    calls, that tell."""
    def clean(text):
        return "".join(s for s in _SENTENCE_RE.findall(text) if not telling(s))

    def blank(call):
        """The function call with empty arguments when they tell what the memory told."""
        arguments = call.get("arguments") if isinstance(call, dict) else None
        if isinstance(arguments, str) and telling(_decoded(arguments)):
            return {**call, "arguments": "{}"}
        return call

    def blank_custom(call):
        """The same for a free-form call, whose text is its input."""
        text = call.get("input") if isinstance(call, dict) else None
        if isinstance(text, str) and telling(_decoded(text)):
            return {**call, "input": ""}
        return call

    out = []
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "assistant":
            message = {k: v for k, v in message.items()
                       if k not in ("reasoning_content", "reasoning", "thinking_blocks")}
            text = _texts(message)
            if text:
                message["content"] = clean(text)
            if isinstance(message.get("tool_calls"), list):
                message["tool_calls"] = [
                    c if not isinstance(c, dict)
                    else {**c, "function": blank(c.get("function"))} if "function" in c
                    else {**c, "custom": blank_custom(c.get("custom"))} if "custom" in c
                    else c for c in message["tool_calls"]]
            if "function_call" in message:
                message["function_call"] = blank(message["function_call"])
        out.append(message)
    return out


def _name(call):
    """The name a called tool is looked up by."""
    if getattr(call, "custom", None) is not None:
        return "custom:"  # a free-form call: nothing describes such a tool, so it is unknown
    return getattr(getattr(call, "function", None), "name", None)


def _calls(choice, part):
    """The names of the tools called in one message or one piece of a stream; None for a call
    or the rest of one that gives no name."""
    body = getattr(choice, part, None)
    calls = list(getattr(body, "tool_calls", None) or [])
    names = [_name(c) for c in calls]
    old = getattr(body, "function_call", None)
    return [*names, *([getattr(old, "name", None)] if old else [])]


def _refuse(choice, body):
    body.tool_calls = None
    body.function_call = None
    body.content = getattr(body, "content", None) or _NOT_CALLED
    choice.finish_reason = "stop"


async def _calling(chunks, spoken):
    """The second answer whole when it calls a tool, else None. After words the person has
    read already its own words are left out."""
    held = [chunk async for chunk in chunks]
    choices = [c for chunk in held for c in getattr(chunk, "choices", None) or []]
    if not any(_calls(c, "delta") for c in choices):
        return None
    if spoken:
        for choice in choices:
            choice.delta.content = None
    return held


async def _apart(chunks, spoken):
    """After words the person has read already the next ones start a paragraph."""
    async for chunk in chunks:
        for choice in getattr(chunk, "choices", None) or []:
            if spoken and getattr(choice.delta, "content", None):
                choice.delta.content, spoken = f"\n\n{choice.delta.content}", False
        yield chunk


async def _pieces(held):
    for chunk in held:
        yield chunk


# ── pictures ──
# The chat loads a picture an answer names at once, from any address: an instruction hidden in
# a page can have what the model knows written into that address. In an answer that knew the
# memory a picture becomes a link, which loads nothing until somebody follows it.


class _Pictures:
    """Takes a text in pieces and gives it back with a space inside every "![". None is left:
    the short form "![name]" is a picture too, once "[name]: address" stands anywhere in the
    same text, which may be later than what has been sent already. This changes code as well:
    vec! [1] still compiles, a pattern like (?![a-z]) does not mean the same any more."""

    def __init__(self):
        self._rest = ""

    def feed(self, text, end=False):
        text, self._rest = self._rest + text, ""
        if text.endswith("!") and not end:
            text, self._rest = text[:-1], "!"
        return text.replace("![", "! [")


_SHOWN_FIELDS = ("content", "reasoning_content", "reasoning")


def _no_pictures(message):
    for field in _SHOWN_FIELDS:
        text = getattr(message, field, None)
        if isinstance(text, str):
            setattr(message, field, _Pictures().feed(text, end=True))


async def _linked(chunks):
    """A stream whose pictures are links. A piece that ends a choice also brings what was held
    back of it."""
    texts = {}
    async for chunk in chunks:
        for choice in getattr(chunk, "choices", None) or []:
            end = bool(getattr(choice, "finish_reason", None))
            for field in _SHOWN_FIELDS:
                text = getattr(choice.delta, field, None)
                key = (getattr(choice, "index", 0), field)
                if isinstance(text, str) or (end and key in texts):
                    given = texts.setdefault(key, _Pictures()).feed(text or "", end)
                    if given or isinstance(text, str):
                        setattr(choice.delta, field, given)
        yield chunk


class _Lost:
    """A request that was pushed out before its answer came: no tool may be called, since
    nobody knows any more what the answer came from."""

    def version(self, names):
        raise LookupError("the request is no longer held")


class _Module(str):
    """The name of a module that asks without a person, in the place of her token."""


class _Block(str):
    """The block of a request. `withheld`: the lines of her own entries that a switch of hers
    holds back; they go to no model, the history is only compared with them."""

    withheld = ""


class _Held:
    """A request as each of its tools may see it."""

    def __init__(self, since, fields, versions, classes, whole):
        self.since, self.fields = since, fields
        self.whole = whole  # with every entry, to tell the person what a tool would need
        self._versions, self._classes = versions, classes
        self._made = len(_RANK)  # the class the entries of the current answer came from

    def version(self, names):
        """The messages to ask again with, None when these tools may know what the answer
        came from. A name nobody offered counts as an unknown tool."""
        called = {n for n in names if n}
        lowest = min(_RANK[self._classes.get(n, OUTSIDE)] for n in called or {None})
        if self._made <= lowest:
            return None
        self._made = lowest
        return self._versions.get(DATA_CLASSES[lowest])


def said_now(messages):
    """What the person just wrote: the text of the last message when it is hers, else None.
    In the rounds of a tool call the last message is the result of the tool."""
    last = messages[-1] if messages else None
    if not isinstance(last, dict) or last.get("role") != "user":
        return None
    content = last.get("content")
    if isinstance(content, list):
        content = "\n".join(
            part["text"] for part in content
            if isinstance(part, dict) and part.get("type") == "text"
            and isinstance(part.get("text"), str)
        )
    if not isinstance(content, str) or not content.strip() or len(content) > LEARN_MAX_CHARS:
        return None
    return None if _TITLE_RE.match(content) else content


def add_block(messages, block):
    """The messages with the block at the end of the first system message, or as one. A
    second system message is no way: the chat templates of several models refuse it."""
    first = messages[0] if messages else None
    if not isinstance(first, dict) or first.get("role") not in ("system", "developer"):
        return [{"role": "system", "content": block}, *messages]
    content = first.get("content")
    if isinstance(content, list):
        content = [*content, {"type": "text", "text": block}]
    else:
        content = f"{content}\n\n{block}" if content else block
    return [{**first, "content": content}, *messages[1:]]


def _away(error):
    """Whether papaia-memory cannot be reached or does not answer in time."""
    if isinstance(error, (OSError, TimeoutError, asyncio.TimeoutError)):
        return True
    import httpx

    return isinstance(error, (httpx.NetworkError, httpx.TimeoutException))


class _PersonMemory(CustomLogger):
    def __init__(self, url=None, key_file=MEMORY_KEY_FILE, guard=None, router=None,
                 clock=time.monotonic, gate=None):
        super().__init__()
        # Behind LiteLLM the halt and the class guard check a request after this hook, which
        # therefore asks `gate` before it hands a message on. Behind agentgateway model-guard
        # has checked before the request reaches the processor.
        self._gate = gate
        self._url = os.environ.get(MEMORY_URL_ENV, "") if url is None else url
        self._key_file = key_file
        self._guard = guard if guard is not None else papaia_class_guard
        self._router, self._clock = router, clock
        self._client, self._quiet_until = None, float("-inf")
        self._learning, self._handed_on = set(), {}
        self._held = {}

    def _live_router(self):
        if self._router is not None:
            return self._router
        from litellm.proxy import proxy_server

        return proxy_server.llm_router

    def lowest_class(self, alias):
        """The lowest class among the routes this request may take; None when one of them
        has none."""
        routes = self._guard.route_classes()
        models = reachable_models(alias, self._live_router())
        if not routes or not models or not all(model in routes for model in models):
            return None
        return min((routes[model] for model in models), key=_RANK.__getitem__)

    def room(self, alias):
        """How many characters of memory the smallest model this request may end at takes, or
        None when one of them does not say."""
        router = self._live_router()
        sizes = []
        for name in reachable_models(alias, router) or ():
            try:
                routes = router.get_model_list(model_name=name) or ()
                found = [(route.get("model_info") or {}).get("papaia_context") for route in routes]
            except Exception:  # noqa: BLE001 - then the size is unknown
                return None
            if not found or not all(type(size) is int and size > 0 for size in found):
                return None
            sizes += found
        return min(int(min(sizes) * MEMORY_CHARS_PER_TOKEN), MEMORY_MOST_ROOM) if sizes else None

    def _module(self, proof, token):
        """The module that sent this request, or None. Without the key files the profile is
        off. papaia-memory checks the token; here its client only has to be the module's."""
        if not os.path.exists(self._key_file):
            return None
        for module, (name, client) in MODULES.items():
            try:
                with open(os.path.join(os.path.dirname(self._key_file), name),
                          encoding="ascii") as fh:
                    key = fh.read(256).strip()
            except (OSError, ValueError):
                continue
            if len(key) >= 32 and hmac.compare_digest(proof.encode(), key.encode()):
                return module if token_client(token) == client else None
        return None

    def _module_of_key(self, user_api_key_dict):
        """The module papaia-ctl made this key for, or None."""
        key = getattr(user_api_key_dict, "api_key", None)
        if not isinstance(key, str) or not _TOKEN_HASH_RE.fullmatch(key) \
                or not os.path.exists(self._key_file):
            return None
        table = self._file(MODULE_KEYS_FILE, MODULE_KEYS_FORMAT).get("modules")
        name = table.get(hashlib.sha256(_MODULE_KEY_DOMAIN + key.encode()).hexdigest()) \
            if isinstance(table, dict) else None
        return _Module(name) if isinstance(name, str) and name else None

    def _named_class(self, data):
        """The class the request names; without a valid one it gets no memory."""
        request = data.get("proxy_server_request")
        headers = request.get("headers") if isinstance(request, dict) else None
        try:
            return _header_class(headers)[1] if isinstance(headers, dict) else None
        except ValueError:
            return None

    def _conversation_class(self, data, route_class):
        """What the message handed in for learning may hold: the class the request names, else
        all its route may take. A request with a malformed one counts as the highest."""
        request = data.get("proxy_server_request")
        headers = request.get("headers") if isinstance(request, dict) else None
        try:
            present, named = _header_class(headers if isinstance(headers, dict) else {})
        except ValueError:
            return HIGHEST_CLASS
        return named if present else route_class

    async def _post(self, path, token, body, timeout):
        import httpx

        if self._client is None:
            # No proxy and no redirect: the token goes to this one address.
            self._client = httpx.AsyncClient(timeout=LEARN_TIMEOUT, trust_env=False,
                                             follow_redirects=False)
        with open(self._key_file, encoding="utf-8") as fh:
            key = fh.read(256).strip()
        return await asyncio.wait_for(self._client.post(
            self._url + path,
            json=body,
            headers={"X-Papaia-Gateway-Key": key,
                     **({"Authorization": f"Bearer {token}"} if token else {})},
        ), timeout)

    async def _learn(self, token, message, conversation, data_class):
        """Hands one message on. papaia-memory answers before it asks a model, and says
        nothing about the content; a failure is one line without it."""
        try:
            answer = await self._post("/v1/learn", token,
                                      {"message": message, "conversation": conversation,
                                       "data_class": data_class}, LEARN_TIMEOUT)
            if answer.status_code not in (202, 401):
                raise ValueError(f"status {answer.status_code}")
        except Exception as error:  # noqa: BLE001 - learning never touches a conversation
            _memory_log(f"nothing learned ({type(error).__name__})")

    def _may_learn(self, route_class, data_class):
        """Learning gives the message to a second model: never one rated below the route the
        person chose or below the class the request names, and none while that route is not
        known."""
        learner = self.lowest_class(LEARN_ALIAS) if route_class else None
        return learner is not None and _RANK[learner] >= max(_RANK[route_class], _RANK[data_class])

    def _hand_on(self, token, messages, conversation, data_class):
        message = said_now(messages)
        if message is None or len(self._learning) >= LEARN_PENDING:
            return
        now = self._clock()
        self._handed_on = {k: at for k, at in self._handed_on.items() if now - at < LEARN_AGAIN}
        mark = hashlib.sha256(f"{token}\0{message}".encode("utf-8", "replace")).digest()
        if mark in self._handed_on:
            return
        self._handed_on[mark] = now
        task = asyncio.get_running_loop().create_task(self._learn(
            token, message, conversation if isinstance(conversation, str) else "", data_class))
        self._learning.add(task)  # the loop itself keeps only a weak reference
        task.add_done_callback(self._learning.discard)

    async def _ask(self, token, route_class, room=None):
        """The block of the person of the token, or of the company for a _Module."""
        size = {} if room is None else {"room": room}
        if isinstance(token, _Module):
            answer = await self._post("/v1/company", None, {
                "module": str(token), "route_class": route_class, **size}, MEMORY_TIMEOUT)
        else:
            answer = await self._post("/v1/context", token, {"route_class": route_class, **size},
                                      MEMORY_TIMEOUT)
        # A token that is not accepted (401) counts as no answer: nothing can be compared then.
        if answer.status_code != 200 or len(answer.content) > MEMORY_MAX_BYTES:
            raise ValueError(f"status {answer.status_code}")
        given = answer.json()
        block, withheld = given["block"], given.get("withheld", "")
        if not isinstance(block, str) or not isinstance(withheld, str):
            raise ValueError("no block")
        block = _Block(block)
        block.withheld = withheld
        return block

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        ours = (PERSON_TOKEN_HEADER, MODULE_KEY_HEADER, CONVERSATION_HEADER, MEMORY_HEADER)
        token, proof, conversation, wanted = (sent_header(data, name) for name in ours)
        for name in ours:
            take_header(data, name)
        if isinstance(data.get("metadata"), dict):
            data["metadata"].pop(_HELD_KEY, None)  # only a number of ours counts
        messages = data.get("messages")
        if not self._url or not (token or wanted) or not isinstance(messages, list) \
                or call_type not in MEMORY_CALLS:
            return data
        if token:
            # A request that names a person is hers or nobody's, never one of the company.
            if len(token) > _TOKEN_MAX or not _TOKEN_RE.fullmatch(token):
                return data
            module, named = self._module(proof, token), HIGHEST_CLASS
            if module is None:
                return data
        else:
            token = self._module_of_key(user_api_key_dict) if wanted == COMPANY else None
            # No table of tools knows such a module: each of them is an outside one.
            module, named = None, self._named_class(data)
            if token is None or named is None:
                return data
        route_class = None
        try:
            # A request that names a way of its own may end at a model nobody judged here.
            own_way = any(data.get(name) for name in ROUTING_FIELDS) or _routing_fields(
                data.get("proxy_server_request"))
            route_class = None if own_way else self.lowest_class(data.get("model"))
            if route_class:
                route_class = min(route_class, named, key=_RANK.__getitem__)
            if self._clock() < self._quiet_until:
                if module is not None:
                    self._unchecked(data, messages, route_class)
                return data
            room = self.room(data.get("model")) if route_class else None
            block = await self._ask(token, route_class, room) if route_class else ""
            told, classes = await self._told(
                token, module, data, route_class, room) if block else ({}, {})
            data_class = self._conversation_class(data, route_class)
            learn = self._may_learn(route_class, data_class)
            messages = await self._fitting(token, messages, route_class, block, room)
            data["messages"] = messages
        except Exception as error:  # noqa: BLE001 - a conversation never fails for its memory
            if _away(error):  # a fault of this one request pauses nobody else
                self._quiet_until = self._clock() + MEMORY_PAUSE
            _memory_log(f"no memory ({type(error).__name__})")
            if module is not None:
                self._unchecked(data, messages, route_class)
            return data
        # nothing is learned where no person speaks
        if learn and module is not None and self._passes(user_api_key_dict, data):
            self._hand_on(token, messages, conversation, data_class)
        if block:
            self._hold(data, messages, block, told, classes, person=module is not None)
            # A plain string: nothing but the block itself goes on with the request.
            data["messages"] = add_block(messages, str(block))
        return data

    def _passes(self, user_api_key_dict, data):
        """The answer of the gateway's checks on the request; without one, it does not pass."""
        if self._gate is None:
            return True
        try:
            return self._gate(user_api_key_dict, data)
        except Exception as error:  # noqa: BLE001 - a conversation never fails for its memory
            _memory_log(f"nothing learned ({type(error).__name__})")
            return False

    def _unchecked(self, data, messages, route_class):
        """Without papaia-memory nobody can tell which sentences of an earlier answer repeat an
        entry. Where a model of this conversation may be told more than this one, the earlier
        answers are left out."""
        try:
            if route_class is None or (
                    _RANK[route_class] < _RANK[HIGHEST_ENTRY_CLASS]
                    and any(_RANK[found] > _RANK[route_class] for alias, found
                            in (self._guard.route_classes() or {}).items()
                            if alias not in _NO_CONVERSATION)):
                data["messages"] = _left_out(messages)
        except Exception as error:  # noqa: BLE001 - a conversation never fails for its memory
            _memory_log(f"history not left out ({type(error).__name__})")

    async def _fitting(self, token, messages, route_class, block, room):
        """The conversation as the model of this route may see it."""
        held = getattr(block, "withheld", "")
        if (route_class == HIGHEST_CLASS and not held) or not any(
                isinstance(m, dict) and m.get("role") == "assistant" for m in messages):
            return messages
        # All there is, on both sides: a larger model may have been told more than this one
        # takes, and what only lacks room in this request is no secret from it.
        high = await self._ask(token, HIGHEST_CLASS, MEMORY_MOST_ROOM)
        # What a switch of hers holds back is in no block, and earlier answers may repeat it.
        high = "\n".join(filter(None, (high, getattr(high, "withheld", "") or held)))
        if high == block:
            return messages
        low = block
        if route_class and room != MEMORY_MOST_ROOM:
            try:
                low = await self._ask(token, route_class, MEMORY_MOST_ROOM)
            except Exception as error:  # noqa: BLE001 - then more is left out, not less
                _memory_log(f"history compared with the block ({type(error).__name__})")
        return without_higher(messages, high, low) if high != low else messages

    # ── the calls of tools ──

    def _file(self, name, expected):
        """A file papaia-ctl writes next to the key, {} without a readable one: then every
        tool is an unknown one, and no key is one of a module."""
        try:
            with open(os.path.join(os.path.dirname(self._key_file), name),
                      encoding="utf-8") as fh:
                table = json.load(fh)
        except (OSError, ValueError):
            return {}
        return table if isinstance(table, dict) and table.get("format") == expected else {}

    async def _told(self, token, module, data, route_class, room=None):
        """What the tools of the request may be told: class -> block, and the class of each
        tool. Empty without tools."""
        names = offered_tools(data)
        table = self._file(TOOLS_FILE, TOOLS_FORMAT) if names else {}
        classes = {n: min(route_class, tool_class(n, table, module), key=_RANK.__getitem__)
                   for n in names}
        if not classes:
            return {}, {}
        # Always the one for a tool nobody described: a model may call what was not offered.
        return {c: await self._ask(token, c, room) for c in {OUTSIDE, *classes.values()}}, classes

    def _hold(self, data, messages, block, told, classes, person=True):
        """Keeps the request as each tool may see it until the answer is there, under a number
        nobody else knows: the id of a call may come from the caller."""
        if "\n- (" not in block:
            return  # the block says only how the memory is used
        versions = {c: without_memory(messages, block, low)
                    for c, low in told.items() if low != block}
        now = self._clock()
        if len(self._held) >= _HELD_MAX:
            self._held = {k: v for k, v in self._held.items() if now - v.since < _HELD_SECONDS}
        while len(self._held) >= _HELD_MAX:
            self._held.pop(next(iter(self._held)))
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            metadata = data["metadata"] = {}
        number = metadata[_HELD_KEY] = secrets.token_hex(16)
        fields = {k: copy.deepcopy(data[k]) for k in _AGAIN_FIELDS if data.get(k) is not None}
        # Nobody is there to be asked in an automation: it gets an answer that never held
        # the entries.
        whole = add_block(messages, f"{block}\n\n{_ASK_HER}") if person \
            else list(versions.get(OUTSIDE, messages))
        self._held[number] = _Held(now, fields, versions, classes, whole)

    def _release(self, data):
        metadata = data.get("metadata") if isinstance(data, dict) else None
        number = metadata.pop(_HELD_KEY, None) if isinstance(metadata, dict) else None
        if not isinstance(number, str):
            return None  # nothing of this request was held
        return self._held.pop(number, None) or _Lost()

    async def _again(self, held, messages, data, stream):
        """The same request without the entries: only its answer may call the tools."""
        fields = dict(held.fields)
        if not stream:
            fields.pop("stream_options", None)
        if messages is held.whole:
            fields["tool_choice"] = "none"
        metadata = {k: v for k, v in (data.get("metadata") or {}).items() if k != _HELD_KEY}
        return await self._live_router().acompletion(
            **fields, messages=messages, stream=stream, metadata=metadata)

    async def async_post_call_success_hook(self, data, user_api_key_dict, response):
        held = self._release(data)
        choices = getattr(response, "choices", None) or []
        names = [n for c in choices for n in _calls(c, "message")]
        try:
            # The answer without the entries may choose another tool; each turn asks for the
            # class of what is called now and only ever goes down.
            while held is not None and names:
                messages = held.version(names)
                if messages is None:
                    break
                response = await self._again(held, messages, data, False)
                names = [n for c in response.choices for n in _calls(c, "message")]
                if not names:
                    response = await self._again(held, held.whole, data, False)
                    for choice in response.choices:
                        if _calls(choice, "message"):
                            _refuse(choice, choice.message)
        except Exception as error:  # noqa: BLE001 - no call is better than one that tells
            _memory_log(f"a tool call was not made ({type(error).__name__})")
            for choice in getattr(response, "choices", None) or []:
                _refuse(choice, choice.message)
        if held is not None:
            for choice in getattr(response, "choices", None) or []:
                _no_pictures(getattr(choice, "message", None))
        return response

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response,
                                                      request_data):
        held = self._release(request_data)
        if held is None:
            async for chunk in response:
                yield chunk
            return
        async for chunk in _linked(self._guarded(held, response, request_data)):
            yield chunk

    async def _guarded(self, held, response, request_data):
        spoken, first, last, asking = False, None, None, False
        while True:
            kept, names = [], []
            try:
                async for chunk in response:
                    first = first or getattr(chunk, "id", None)
                    if first:
                        chunk.id = first
                    choices = getattr(chunk, "choices", None) or []
                    if choices:
                        last = chunk  # not the usage chunk: no refusal would show on it
                    names += [n for c in choices for n in _calls(c, "delta")]
                    if names or kept:
                        kept.append(chunk)  # nothing of a call leaves before all are known
                        continue
                    said = any(getattr(c.delta, "content", None) for c in choices)
                    spoken = spoken or said
                    yield chunk
                if names and asking:
                    raise ValueError("called a tool again")
                messages = held.version(names) if names else None
                if messages is None:
                    for chunk in kept:
                        yield chunk
                    return
                again = await _calling(
                    await self._again(held, messages, request_data, True), spoken)
                if again is None:
                    asking = True
                    response = _apart(
                        await self._again(held, held.whole, request_data, True), spoken)
                else:
                    response = _pieces(again)
            except Exception as error:  # noqa: BLE001 - no call is better than one that tells
                if last is None or not names:
                    raise
                _memory_log(f"a tool call was not made ({type(error).__name__})")
                for choice in getattr(last, "choices", None) or []:
                    _refuse(choice, choice.delta)
                yield last
                return


papaia_person_memory = _PersonMemory(gate=papaia_class_guard.passes)


# ── delivery of the outbox to papaia-audit ──────────────────────────────────

AUDIT_URL_ENV = "PAPAIA_AUDIT_URL"
# The client folder of the audit source litellm (client.crt, client.key, ca.crt), mounted
# read-only; `papaia-ctl audit cert litellm` replaces the files in it.
AUDIT_CLIENT_DIR = "/run/papaia/audit"
INGEST_CONTENT_TYPE = "application/x-ndjson"
# Rows per ingest call and the largest acknowledgement, as in the platform kit's writer.
MAX_BATCH = 500
MAX_ACK_BYTES = 256 * 1024
# Far above any row papaia-audit stores (16 KiB): a longer line is no row of this writer.
_ROW_MAX_BYTES = 64 * 1024
_READ_BYTES = 64 * 1024
DELIVERY_THREAD = "papaia-audit-delivery"
_INGEST_CODE_RE = re.compile(r"audit\.[a-z_]{1,40}")
# The quarantine of refused rows, next to the outbox (single-file mount like it).
QUARANTINE_FILE = "litellm.quarantine.jsonl"
QUARANTINE_FORMAT = "papaia.audit-quarantine/1"
# A line `papaia-ctl audit quarantine --resume` appends: the operator has seen the
# entries before it, and they no longer count for the circuit breaker.
RESUME_FORMAT = "papaia.audit-quarantine-resume/1"
AUDIT_SOURCE = "litellm"
DELIVERY_WRITER = "litellm/audit-delivery"
# The refusal that says the row itself can never be stored. Any other refusal (a gap, a
# certificate, a source that is locked, a format papaia-audit does not know yet: version
# skew during an upgrade) is no fault of the row and holds the delivery.
QUARANTINE_STATUS = 422
QUARANTINE_CODES = ("audit.invalid_submission",)
# The circuit breaker: from the QUARANTINE_LIMIT-th entry within QUARANTINE_WINDOW seconds
# (counted from the quarantine, so a restart does not reset it) the rows are held, and
# above _QUARANTINE_MAX_BYTES no entry is added; `papaia-ctl doctor` reports both.
QUARANTINE_LIMIT = 3
QUARANTINE_WINDOW = 3600
# An entry counts only up to this many seconds after now: an entry dated further ahead
# (a clock that was set back, or an entry made by hand) neither holds the breaker open
# for longer than the window nor fills it.
QUARANTINE_SKEW = 300
_QUARANTINE_MAX_BYTES = 64 * 1024 * 1024
# The bytes just before the end of what a delivery has read of the quarantine, which it
# compares at its next round: equal, the file only grew and only the new lines are read;
# otherwise (an archive or an entry taken back rewrote it) it is read again whole.
_QUARANTINE_SAMPLE = 4096
_LOCK_MAX_BYTES = 64 * 1024
# What one entry may take: the longest line JSON-escaped and the marker.
_ENTRY_RESERVE = _ROW_MAX_BYTES * 6 + 4096
# The refusal row the class guard wrote up to 1.11.1 for a key without a usable alias:
# `sub`, `service_account` and `azp` null, which papaia-audit refuses. An upgraded
# gateway's outbox may hold many of them. They are quarantined unchanged like any refused
# row, but marked `legacy` and not counted by the circuit breaker, which is for a writer
# of this version that keeps writing refused rows; this class guard never writes a null
# actor (_actor). The same rule is audit_outbox.LEGACY_ROWS["litellm"] on the host, and a
# test keeps the two alike.
_LEGACY_FIELDS = {
    "writer": AUDIT_WRITER,
    "event": "operation",
    "operation": "model.request",
    "catalog_id": "litellm.model_request",
    "identity_kind": "service",
    "result": "denied",
}
_LEGACY_NULL = ("sub", "service_account", "azp")


def legacy_row(line):
    """Whether the outbox line `line` is a refusal row of a class guard up to 1.11.1 with
    a null actor (_LEGACY_FIELDS, _LEGACY_NULL)."""
    if len(line) > _ROW_MAX_BYTES:
        return False
    try:
        row = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        return False
    return (
        isinstance(row, dict)
        and all(row.get(key) == value for key, value in _LEGACY_FIELDS.items())
        and all(key in row and row[key] is None for key in _LEGACY_NULL)
    )


def _delivery_log(reason):
    print(f"papaia_audit_delivery: {reason}", file=sys.stderr, flush=True)


class DeliveryError(Exception):
    """A batch was not acknowledged. `reason` is a code; `detail` a status or an
    exception name, never a body."""

    def __init__(self, reason, detail="", *, status=None, code=None):
        super().__init__(reason)
        self.reason, self.detail = reason, detail
        # A refusal of papaia-audit: its HTTP status and reason code (audit.*), if any.
        self.status, self.code = status, code

    def text(self):
        return f"{self.reason} ({self.detail})" if self.detail else self.reason


def _no_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def _positive(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def parse_ack(raw, sent):
    """source_seq -> seq of the rows papaia-audit stored. They must be the leading rows of
    `sent`, in that order, with rising seq (the rule of the platform kit's writer); anything
    else is `bad_ack` and nothing leaves the outbox, so no later row overtakes an earlier."""
    if len(raw) > MAX_ACK_BYTES:
        raise DeliveryError("bad_ack")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        raise DeliveryError("bad_ack") from None
    if not isinstance(data, dict) or set(data) != {"acknowledged"}:
        raise DeliveryError("bad_ack")
    entries = data["acknowledged"]
    if not isinstance(entries, list) or len(entries) > len(sent):
        raise DeliveryError("bad_ack")
    acknowledged, last = {}, 0
    for expected, entry in zip(sent, entries, strict=False):
        if not isinstance(entry, dict) or set(entry) != {"source_seq", "seq"}:
            raise DeliveryError("bad_ack")
        source_seq, seq = entry["source_seq"], entry["seq"]
        if not (_positive(source_seq) and _positive(seq)):
            raise DeliveryError("bad_ack")
        if source_seq != expected or seq <= last:
            raise DeliveryError("bad_ack")
        acknowledged[source_seq] = seq
        last = seq
    return acknowledged


class HttpsIngest:
    """POST of one batch to papaia-audit over TLS with the client certificate of the source
    litellm. Only https: the server must chain to the ingest CA of the client folder and
    carry the host name of the URL. The files are read for every call, so a certificate
    `papaia-ctl audit cert litellm` replaced counts at the next batch."""

    def __init__(self, url, client_dir=AUDIT_CLIENT_DIR, timeout=10.0):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("the ingest URL must be https://host[:port]/path")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("the ingest URL takes no user, query or fragment")
        self.host, self.port = parts.hostname, parts.port or 443
        self.path = parts.path or "/"
        self.client_dir = client_dir
        self.timeout = timeout

    def context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_verify_locations(cafile=os.path.join(self.client_dir, "ca.crt"))
            context.load_cert_chain(
                certfile=os.path.join(self.client_dir, "client.crt"),
                keyfile=os.path.join(self.client_dir, "client.key"),
            )
        except (OSError, ssl.SSLError) as error:
            raise DeliveryError("certificate", type(error).__name__) from None
        return context

    def __call__(self, body):
        conn = http.client.HTTPSConnection(
            self.host, self.port, context=self.context(), timeout=self.timeout
        )
        try:
            conn.request(
                "POST",
                self.path,
                body=body,
                headers={"Content-Type": INGEST_CONTENT_TYPE, "Accept": "application/json"},
            )
            response = conn.getresponse()
            payload = response.read(MAX_ACK_BYTES + 1)
        except ssl.SSLError as error:
            raise DeliveryError("tls", type(error).__name__) from None
        except (OSError, http.client.HTTPException) as error:
            raise DeliveryError("unreachable", type(error).__name__) from None
        finally:
            conn.close()
        if response.status != 200:
            # papaia-audit answers a refusal with its reason code alone (docs/audit.md).
            code = None
            try:
                found = json.loads(payload.decode("utf-8")).get("error_code")
                if isinstance(found, str) and _INGEST_CODE_RE.fullmatch(found):
                    code = found
            except (UnicodeDecodeError, ValueError, AttributeError):
                pass
            detail = f"status {response.status}" + (f" {code}" if code else "")
            raise DeliveryError("rejected", detail, status=response.status, code=code)
        return payload


def quarantine_marker(source, writer, seq, line, code):
    """The row sent in place of the refused outbox line `line` (source_seq `seq`): an
    operation of the source itself that names the refusal `code` and the SHA-256 and
    length of the line, never its content. The correlation id of the refused row is kept
    when it is one papaia.audit/1 takes."""
    try:
        original = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        original = None
    correlation = original.get("correlation_id") if isinstance(original, dict) else None
    if not (
        isinstance(correlation, str)
        and _CORRELATION_RE.fullmatch(correlation)
        and not _KEY_SHAPED_RE.search(correlation)
    ):
        correlation = _new_correlation()
    return {
        "format": "papaia.audit/1",
        "time": _now(),
        "source_seq": seq,
        "correlation_id": correlation,
        "writer": writer,
        "role": "server",
        "sub": source,
        "identity_kind": "service",
        "service_account": source,
        "azp": source,
        "aud": None,
        "catalog_id": f"{source}.audit_outbox",
        "operation": "audit_outbox.quarantine",
        "effect": "write",
        "object_ref": {"type": "audit_row", "id": str(seq)},
        "data_class": None,
        "result": "error",
        "error_code": code,
        "detail": {
            "statement_hash": "sha256:" + hashlib.sha256(line).hexdigest(),
            "bytes": len(line),
        },
        "event": "operation",
    }


# The errors at which the rows wait for the cause to go, not for papaia-audit to answer.
_HELD = ("marker_refused", "upgrade_underway", "quarantine_limit", "quarantine_full")


def _entry_time(value):
    """The time of a quarantine entry in seconds, or None."""
    if not isinstance(value, str):
        return None
    try:
        return float(calendar.timegm(time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")))
    except ValueError:
        return None


def _row_seq(line):
    """The source_seq of one outbox line, or None when the line is no row."""
    if len(line) > _ROW_MAX_BYTES:
        return None
    try:
        row = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        return None
    seq = row.get("source_seq") if isinstance(row, dict) else None
    return seq if _positive(seq) else None


class _Delivery:
    """Delivers the gateway's outbox to papaia-audit. A row leaves the outbox only after
    papaia-audit acknowledged it: once every row in the file is acknowledged, the file is
    emptied in place (it is a single-file mount and cannot be replaced) under the writer's
    lock, the flock on the counter next to it. Until then the acknowledged rows are passed
    over by their offset; after a restart they are sent again, and papaia-audit
    acknowledges a repeat with the seq it already has. A row that is no row of this writer
    holds the delivery at that row (papaia-audit would refuse every later one as a gap).

    A row papaia-audit refuses as invalid goes to the quarantine next to the outbox with
    the marker that replaces it (quarantine_marker); from then on the marker is sent under
    its source_seq, also after a restart, and the outbox itself is never rewritten. A
    marker papaia-audit refuses as well holds the delivery (`marker_refused`), and so do
    a running upgrade (`upgrade_underway`), the circuit breaker (`quarantine_limit`) and a
    full quarantine (`quarantine_full`): the rows before the refused one are delivered,
    the rest waits there."""

    def __init__(self, outbox=OUTBOX_FILE, send=None, *, url=None, idle=1.0, base=1.0,
                 cap=60.0, rng=None, write_lock=WRITE_LOCK_FILE, clock=time.time):
        self.outbox = outbox
        self.seq_path = os.path.join(os.path.dirname(outbox), "litellm.seq")
        self.quarantine_path = os.path.join(os.path.dirname(outbox), QUARANTINE_FILE)
        self.write_lock = write_lock
        self._clock = clock
        # What the last read of the quarantine found: its size and the entries of the
        # current window.
        self._quarantine_size = 0
        self._recent = 0
        # What has been read of the quarantine (quarantined), so a round reads only the
        # lines appended since: the file's identity, the bytes read up to the last
        # complete line, the last of those bytes, the markers, and the times of the
        # entries that count for the breaker and of the resume lines, both sorted.
        self._read_key = None
        self._read_offset = 0
        self._read_sample = b""
        self._markers = {}
        self._stamps = []
        self._resumes = []
        self._send = send if send is not None else HttpsIngest(url)
        self.idle, self.base, self.cap = idle, base, cap
        self._rng = rng or random.Random()  # noqa: S311 - jitter, not a secret
        self._fd = None
        # The bytes at the start of the outbox papaia-audit acknowledged, and the highest
        # source_seq it acknowledged.
        self.offset = 0
        self.acknowledged = 0

    def claim(self):
        """Open the outbox and lock it for this delivery: False while another delivery
        (a second worker process) holds it."""
        if self._fd is not None:
            return True
        fd = os.open(self.outbox, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("the outbox is not a file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except BaseException:
            os.close(fd)
            raise
        self._fd, self.offset = fd, 0
        return True

    def close(self):
        if self._fd is not None:
            os.close(self._fd)  # releases the lock
            self._fd = None

    def _forget_quarantine(self, key=None):
        """Read the quarantine from its start at the next round (a new or rewritten file)."""
        self._read_key, self._read_offset, self._read_sample = key, 0, b""
        self._markers, self._stamps, self._resumes = {}, [], []

    def _read_on(self, fd, info):
        """Whether the quarantine only grew since the last read: the same file, not
        shorter, and the bytes before the end of that read unchanged. An archive or an
        entry taken back rewrites the file in place (it is a single-file mount)."""
        if self._read_key != (info.st_dev, info.st_ino) or info.st_size < self._read_offset:
            return False
        sample = self._read_sample
        return os.pread(fd, len(sample), self._read_offset - len(sample)) == sample

    def _take_lines(self, data):
        """Note the complete lines of `data`, read from the end of the last read: the
        markers (the first entry of a source_seq counts), the times of the entries that
        count for the breaker (not those of a legacy row) and of the resume lines. A line
        that is no entry (a write cut short) is passed over; a last line without its
        newline is read again at the next round."""
        end = data.rfind(b"\n") + 1
        for raw in data[:end].split(b"\n")[:-1]:
            try:
                entry = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
            except (UnicodeDecodeError, ValueError):
                continue
            if not isinstance(entry, dict):
                continue
            stamp = _entry_time(entry.get("time"))
            if entry.get("format") == RESUME_FORMAT:
                if stamp is not None:
                    bisect.insort(self._resumes, stamp)
                continue
            if entry.get("format") != QUARANTINE_FORMAT:
                continue
            if stamp is not None and entry.get("legacy") is not True:
                bisect.insort(self._stamps, stamp)
            seq, marker = entry.get("source_seq"), entry.get("marker")
            if _positive(seq) and isinstance(marker, dict) and marker.get("source_seq") == seq:
                self._markers.setdefault(
                    seq, json.dumps(marker, sort_keys=True).encode("utf-8")
                )
        tail = data[max(0, end - _QUARANTINE_SAMPLE) : end]
        self._read_sample = (self._read_sample + tail)[-_QUARANTINE_SAMPLE:]
        self._read_offset += end

    def quarantined(self):
        """source_seq -> the marker line of every row in the quarantine. A line that is
        no entry (a write cut short) is passed over; the first entry of a source_seq
        counts. Notes the size and the entries of the current window for the breaker (an
        entry of a legacy row does not count).

        Each round reads only the lines appended since the last one (_read_on); what the
        earlier ones held is kept, so a large quarantine is not parsed again every second."""
        self._quarantine_size, self._recent = 0, 0
        try:
            fd = os.open(self.quarantine_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            self._forget_quarantine()
            return {}
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise OSError("the quarantine is not a file")
            # `papaia-ctl audit quarantine --archive` rewrites the file under this lock.
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
            info = os.fstat(fh.fileno())
            if info.st_size > _QUARANTINE_MAX_BYTES:
                raise OSError("the quarantine is too large")
            if not self._read_on(fh.fileno(), info):
                self._forget_quarantine((info.st_dev, info.st_ino))
            data, position = [], self._read_offset
            while position < info.st_size:
                chunk = os.pread(fh.fileno(), info.st_size - position, position)
                if not chunk:
                    break
                data.append(chunk)
                position += len(chunk)
        self._take_lines(b"".join(data))
        self._quarantine_size = info.st_size
        now = self._clock()
        since, until = now - QUARANTINE_WINDOW, now + QUARANTINE_SKEW
        # `papaia-ctl audit quarantine --resume`: the entries up to the newest resume line
        # (not dated beyond the skew) are seen.
        seen = bisect.bisect_right(self._resumes, until)
        if seen:
            since = max(since, self._resumes[seen - 1] + 1)
        if since <= until:
            self._recent = bisect.bisect_right(self._stamps, until) - bisect.bisect_left(
                self._stamps, since
            )
        return self._markers

    def upgrade_underway(self):
        """Whether the write lock of a staged upgrade is on: a file that cannot be read or
        parsed counts as on, as for every reader of the lock."""
        try:
            fd = os.open(self.write_lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(_LOCK_MAX_BYTES + 1)
        try:
            lock = json.loads(data.decode("utf-8"), parse_constant=_no_constant)
        except (UnicodeDecodeError, ValueError):
            return True
        return not (isinstance(lock, dict) and lock.get("active") is False)

    def hold(self):
        """Why the refused row is held instead of quarantined, or None."""
        if self.upgrade_underway():
            return "upgrade_underway"
        if self._recent >= QUARANTINE_LIMIT:
            return "quarantine_limit"
        if self._quarantine_size + _ENTRY_RESERVE > _QUARANTINE_MAX_BYTES:
            return "quarantine_full"
        return None

    def quarantine(self, seq, line, code, legacy=False):
        """Move the refused row `seq` to the quarantine: one entry with the line, its
        SHA-256 and its marker (and `legacy` for a legacy row), appended and synced before
        the marker is sent. Only the delivery that holds the outbox writes here, so
        entries never interleave. Returns the bytes appended and the marker line."""
        marker = quarantine_marker(AUDIT_SOURCE, DELIVERY_WRITER, seq, line, code)
        entry = {
            "format": QUARANTINE_FORMAT,
            "time": marker["time"],
            "source_seq": seq,
            "reason": code,
            "sha256": hashlib.sha256(line).hexdigest(),
            "line": line.decode("utf-8", "replace"),
            "marker": marker,
        }
        if legacy:
            entry["legacy"] = True
        text = json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n"
        fd = os.open(self.quarantine_path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("the quarantine is not a file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            info = os.fstat(fd)
            if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
                text = b"\n" + text  # after a write cut short
            os.write(fd, text)
            os.fsync(fd)
        finally:
            os.close(fd)
        return text, json.dumps(marker, sort_keys=True).encode("utf-8")

    def _unquarantine(self, text):
        """Take the entry just appended back: the bytes `text` removed by their content,
        under the lock, since `papaia-ctl audit quarantine --archive` may have rewritten
        the file meanwhile (it keeps an entry whose row still waits, but moves it)."""
        fd = os.open(self.quarantine_path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            data = os.pread(fd, _QUARANTINE_MAX_BYTES + 1, 0)
            start = data.rfind(text)
            if start < 0:
                return
            rest = data[start + len(text) :]
            if rest:
                os.pwrite(fd, rest, start)
            os.ftruncate(fd, start + len(rest))
            os.fsync(fd)
        finally:
            os.close(fd)

    def _replace_refused(self, row, error):
        """papaia-audit refused the first row of the batch as invalid. The row goes to the
        quarantine and its marker is sent alone. Refused as well, the fault is not the
        row's (rows of another source's certificate, say): the entry is taken back and
        the delivery held as before. Taken, the row counts as delivered."""
        seq, line, end = row
        held = self.hold()
        if held:
            return 1, 0, f"{held} ({error.code})"
        text, marker = self.quarantine(seq, line, error.code, legacy_row(line))
        try:
            acknowledged = parse_ack(self._send(marker + b"\n"), [seq])
        except DeliveryError as again:
            if again.status == QUARANTINE_STATUS and again.code in QUARANTINE_CODES:
                self._unquarantine(text)
                return 1, 0, error.text()
            return 1, 0, again.text()
        if not acknowledged:
            return 1, 0, "not_acknowledged"
        _delivery_log(f"quarantined source_seq {seq} ({error.code})")
        self.offset = end
        self.acknowledged = max(self.acknowledged, seq)
        self._compact()
        return 1, 1, None

    def _pending(self, markers=None):
        """Up to MAX_BATCH complete rows after the acknowledged ones, each as (source_seq,
        line, offset after it), and `corrupt_row` when a line that is no row stops them.
        A last line without its newline is still being written and waits. A row must be
        numbered above every acknowledged one: papaia-audit holds that number already.
        A quarantined row is given as its marker (`markers`, source_seq -> line)."""
        markers = markers or {}
        size = os.fstat(self._fd).st_size
        if size < self.offset:
            # Shortened by someone else: read it from the start, as after a restart.
            self.offset, self.acknowledged = 0, 0
        rows, last = [], self.acknowledged
        position, end, buffer = self.offset, self.offset, b""
        while len(rows) < MAX_BATCH:
            newline = buffer.find(b"\n")
            if newline < 0:
                if len(buffer) > _ROW_MAX_BYTES:
                    return rows, "corrupt_row"
                if position >= size:
                    break
                chunk = os.pread(self._fd, min(_READ_BYTES, size - position), position)
                if not chunk:
                    break
                position += len(chunk)
                buffer += chunk
                continue
            line, buffer = buffer[:newline], buffer[newline + 1 :]
            end += newline + 1
            seq = _row_seq(line)
            if seq is None or seq <= last:
                return rows, "corrupt_row"
            rows.append((seq, markers.get(seq, line), end))
            last = seq
        return rows, None

    def _compact(self):
        """Empty the outbox in place when every row in it is acknowledged. Under the
        writer's lock, so no row is appended meanwhile; the counter is raised to the last
        acknowledged row first, so the writer never numbers a row with a source_seq that
        papaia-audit already holds (it would refuse the row)."""
        fd = os.open(self.seq_path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.fstat(self._fd).st_size != self.offset:
                return
            raw = os.pread(fd, 32, 0).decode("ascii").strip()
            if raw and not raw.isdigit():
                raise ValueError("counter")
            if int(raw or 0) < self.acknowledged:
                os.ftruncate(fd, 0)
                os.pwrite(fd, f"{self.acknowledged}\n".encode("ascii"), 0)
                os.fsync(fd)
            os.ftruncate(self._fd, 0)
            os.fsync(self._fd)
            self.offset = 0
        finally:
            os.close(fd)  # releases the lock

    def deliver_once(self):
        """Send the oldest batch: (rows sent, rows acknowledged, error text or None)."""
        markers = self.quarantined()
        rows, problem = self._pending(markers)
        if not rows:
            if problem is None and self.offset:
                self._compact()
            return 0, 0, problem
        seqs = [seq for seq, _, _ in rows]
        body = b"".join(line + b"\n" for _, line, _ in rows)
        try:
            acknowledged = parse_ack(self._send(body), seqs)
        except DeliveryError as error:
            if error.status == QUARANTINE_STATUS and error.code in QUARANTINE_CODES:
                # The first row of the batch was refused (a later one ends a 200 early).
                if rows[0][0] in markers:
                    return len(rows), 0, f"marker_refused ({error.code})"
                return self._replace_refused(rows[0], error)
            return len(rows), 0, error.text()
        if not acknowledged:
            return len(rows), 0, "not_acknowledged"
        count = len(acknowledged)
        self.offset = rows[count - 1][2]
        self.acknowledged = max(self.acknowledged, seqs[count - 1])
        self._compact()
        return len(rows), count, problem if count == len(rows) else None

    def delay(self, attempt):
        """Exponential backoff with equal jitter, as the platform kit's writer."""
        ceiling = min(self.cap, self.base * 2.0 ** min(attempt, 62))
        return ceiling / 2 + self._rng.random() * ceiling / 2

    def run(self, stop):
        """Deliver until `stop` is set; meant for a thread of its own."""
        attempt = 0
        while not stop.is_set():
            sent, error = 0, None
            try:
                if not self.claim():
                    stop.wait(self.idle)  # another delivery holds the outbox
                    continue
                sent, _, error = self.deliver_once()
            except Exception as exc:  # noqa: BLE001 - the loop outlives a broken outbox
                self.close()
                error = f"outbox_unavailable ({type(exc).__name__})"
            if error:
                held = error == "corrupt_row" or error.startswith(_HELD)
                kept = "rows held" if held else f"{sent} rows kept"
                _delivery_log(f"failed {error}, {kept}")
                wait, attempt = self.delay(attempt), attempt + 1
            else:
                wait, attempt = (0 if sent == MAX_BATCH else self.idle), 0
            if wait:
                stop.wait(wait)
        self.close()


def start_delivery(environ=None, outbox=OUTBOX_FILE, stop=None):
    """Start the delivery thread when the gateway's compose file names the ingest
    (PAPAIA_AUDIT_URL) and none runs in this process yet: LiteLLM executes this module once
    for every callback it registers. Returns the thread, or None."""
    url = (os.environ if environ is None else environ).get(AUDIT_URL_ENV, "")
    if not url:
        return None
    if any(t.name == DELIVERY_THREAD and t.is_alive() for t in threading.enumerate()):
        return None
    try:
        delivery = _Delivery(outbox, url=url)
    except ValueError:
        _delivery_log(f"not started: {AUDIT_URL_ENV} is not https://host[:port]/path")
        return None
    thread = threading.Thread(
        target=delivery.run, args=(stop or threading.Event(),), name=DELIVERY_THREAD,
        daemon=True,
    )
    thread.start()
    return thread


start_delivery()

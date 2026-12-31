"""The sandbox of the platform: code execution for a person of the workplace.

Profile `sandbox` (ADR 0061, docs/sandbox.md). An MCP server, JSON-RPC over `POST /mcp`,
and the file endpoints under `/files`. It runs no code and parses no file: the code goes to
an executor, a container without a network that asks for its jobs over a Unix socket
(executor.py). Every reply of an executor is untrusted input.

Every request runs the check chain of papaia-kit: a person's access token whose only
audience is `mcp-sandbox`, from a client a confirmed pairing releases, with the role
`work-user`, not on the revocation list. Files are held in memory, keyed by the token's
`sub` and the session the calling client names, and are gone after their lifetime or a
restart. One `papaia.audit/1` row per operation names the person and the operation, never
code, a file name or content.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import logging
import os
import queue
import re
import select
import selectors
import signal
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import protocol  # noqa: E402
import yaml  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import load_pem_public_key  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from papaia_kit import data_classes  # noqa: E402
from papaia_kit.audit import AuditEventError  # noqa: E402
from papaia_kit.audit.outbox import OutboxError  # noqa: E402
from papaia_kit.audit.transport import HttpsIngestTransport, IngestError  # noqa: E402
from papaia_kit.audit.writer import FileAuditWriter  # noqa: E402
from papaia_kit.authz import (  # noqa: E402
    AuthzDenied,
    AzpAllowList,
    CheckChain,
    Effect,
    JwksCache,
    Principal,
    Request,
    RevocationList,
    ServerConfig,
    Trust,
    bearer_token,
)
from papaia_kit.correlation import (  # noqa: E402
    correlation_id_from_headers,
    is_valid_correlation_id,
)
from papaia_kit.errors import build_envelope  # noqa: E402
from papaia_kit.halt import HaltGuard  # noqa: E402

_log = logging.getLogger("papaia_sandbox")

SERVER_NAME = "papaia-sandbox"
AUDIENCE = "mcp-sandbox"
# The audit source: the common name of the client certificate, and the row's writer.
SOURCE = "mcp-sandbox"
CATALOG_ID = "sandbox.code"
# The module role of the workplace; the realm sync puts it into the exchanged token.
ROLE = "work-user"
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
JSONRPC_KEYS = frozenset({"jsonrpc", "id", "method", "params"})
OPERATION_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
SESSION_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
FILE_ID = re.compile(r"f_[0-9a-f]{32}")
SESSION_META = "papaia/session"
FILES_META = "papaia/files"
DATA_CLASS_META = "papaia/data_class"
ROUTE_CLASS_HEADER = "X-Papaia-Route-Class"
SESSION_HEADER = "X-Papaia-Session"
DATA_CLASS_HEADER = "X-Papaia-Data-Class"

MIB = 1024 * 1024
MAX_BODY = MIB
MAX_JWKS = 256 * 1024
MAX_CODE = 100_000
STDOUT_MAX = 24 * 1024
STDERR_MAX = 8 * 1024
# The room the capped output of an executor's reply may take besides its cut marker.
MAX_STREAM = 64 * 1024
MAX_SESSION_FILES = 50
MAX_UPLOADS = 4
# Document operations (executor/documents.py): the request, and what a comparison takes.
MAX_REQUEST = MIB
TEMPLATE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
TEMPLATE_FORMATS = ("pdf", "docx", "xlsx")
# The field a block of the content needs beside its type, checked here rather than with
# conditions in the schema, which not every model backend takes.
BLOCK_NEEDS = {
    "heading": "text", "paragraph": "text", "bullets": "items", "numbered": "items",
    "table": "rows", "image": "file",
}
COMPARED = (".pdf", ".docx", ".txt", ".md")
MAX_TEMPLATES = 200
QUEUE_SECONDS = 10.0
SUMMARY_KEYS = ("added", "removed", "changed", "unchanged")
# The highest class of a file that goes into a run with network access.
ONLINE_MAX_CLASS = "internal"
# Above the run's own limit: the executor's start of an interpreter and its cleanup.
REPLY_MARGIN = 30.0
REVOCATION_MAX_AGE = 300.0

MEDIA_TYPES = {
    "csv": "text/csv",
    "txt": "text/plain",
    "md": "text/markdown",
    "json": "application/json",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "svg": "image/svg+xml",
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "zip": "application/zip",
}


def media_type(name: str) -> str:
    return MEDIA_TYPES.get(name.rsplit(".", 1)[-1].lower(), "application/octet-stream")


def highest(classes: Sequence[str]) -> str:
    """The highest of the classes; `internal` where nothing states one."""
    return data_classes.highest_of(classes).id if classes else "internal"


def exceeds(data_class: str, limit: str) -> bool:
    return data_classes.exceeds(data_class, limit)


# ── tools ───────────────────────────────────────────────────────────────────


_RUN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["code"],
    "properties": {
        "code": {"type": "string", "minLength": 1, "maxLength": MAX_CODE, "pattern": "\\S"},
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 600},
    },
}
_NO_ARGUMENTS: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {},
}
_TEXT: dict[str, Any] = {"type": "string", "maxLength": 20000}
_CELL: dict[str, Any] = {"type": ["string", "number", "boolean", "null"], "maxLength": 20000}
_ROW: dict[str, Any] = {"type": "array", "maxItems": 50, "items": _CELL}
_ROWS: dict[str, Any] = {"type": "array", "maxItems": 5000, "items": _ROW}


_BLOCK: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["type"],
    "properties": {
        "type": {
            "enum": [
                "heading", "paragraph", "bullets", "numbered", "table", "image", "page_break",
            ]
        },
        "level": {"type": "integer", "minimum": 1, "maximum": 3},
        "text": _TEXT,
        "items": {"type": "array", "maxItems": 500, "items": _CELL},
        "header": _ROW,
        "rows": _ROWS,
        "file": {"type": "string", "minLength": 1, "maxLength": 128},
        "width_cm": {"type": "number", "minimum": 1, "maximum": 30},
    },
}
_CREATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["format", "name"],
    "properties": {
        "format": {"enum": list(TEMPLATE_FORMATS)},
        "name": {"type": "string", "minLength": 1, "maxLength": 100},
        "template": {"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,62}$"},
        "title": {"type": "string", "maxLength": 300},
        "fields": {
            "type": "object",
            "maxProperties": 100,
            "propertyNames": {"pattern": "^[A-Za-z0-9_.-]{1,64}$"},
            "additionalProperties": _CELL,
        },
        "content": {"type": "array", "maxItems": 2000, "items": _BLOCK},
        "sheets": {
            "type": "array",
            "maxItems": 20,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "rows"],
                "properties": {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 31,
                        "pattern": "^[^\\[\\]:*?/\\\\]+$",
                    },
                    "header": _ROW,
                    "rows": _ROWS,
                },
            },
        },
    },
}
_COMPARE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["old", "new"],
    "properties": {
        "old": {"type": "string", "minLength": 1, "maxLength": 128},
        "new": {"type": "string", "minLength": 1, "maxLength": 128},
        "language": {"enum": ["de", "en"]},
    },
}

# Kept equal to src/ai/sandbox/exposes.yaml (tools/tests/test_sandbox_server.py).
INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "run_code": _RUN_SCHEMA,
    "run_code_online": _RUN_SCHEMA,
    "list_files": _NO_ARGUMENTS,
    "list_templates": _NO_ARGUMENTS,
    "create_document": _CREATE_SCHEMA,
    "compare_documents": _COMPARE_SCHEMA,
    "describe_access": _NO_ARGUMENTS,
    "check_access": {
        "type": "object",
        "additionalProperties": False,
        "required": ["resources", "right"],
        "properties": {
            "resources": {
                "type": "array",
                "minItems": 1,
                "maxItems": 100,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type", "id"],
                    "properties": {
                        "type": {"enum": ["sandbox"]},
                        "id": {"type": "string", "minLength": 1, "maxLength": 255},
                    },
                },
            },
            "right": {"enum": ["read", "write", "delete"]},
        },
    },
}


@dataclass(frozen=True)
class Tool:
    effect: Effect
    title: str
    # Read by the model.
    description: str


_RUN_TEXT = (
    "Run Python 3.12 code and get its output. Each call is a new process: nothing but files "
    "is kept between calls, and nothing can be installed. The files of this conversation lie "
    "in the working directory under their names; files the code writes there (not into "
    "folders) are offered to the person. Print what you need to see. Available: the standard "
    "library, numpy, pandas, matplotlib (save figures to a file), openpyxl, reportlab, pypdf "
    "and Pillow."
)
TOOLS: dict[str, Tool] = {
    "run_code": Tool(
        Effect.READ,
        "Run Python code",
        _RUN_TEXT + " There is no network.",
    ),
    "run_code_online": Tool(
        Effect.WRITE,
        "Run Python code with network access",
        _RUN_TEXT + " The code can reach only the hosts the operator of this installation "
        "allows, through an HTTP proxy named in the environment. The person confirms each "
        "call; use it only when a run needs such a host.",
    ),
    "list_files": Tool(
        Effect.READ,
        "List the files of this conversation",
        "List the files of this conversation that code finds in its working directory.",
    ),
    "list_templates": Tool(
        Effect.READ,
        "List the document templates",
        "List the templates of this installation (letterhead, forms, spreadsheets) that "
        "create_document can use.",
    ),
    "create_document": Tool(
        Effect.READ,
        "Create a PDF, Word or Excel file",
        "Create a PDF, Word (docx) or Excel (xlsx) file for the person to download. Give "
        "`content` (headings, paragraphs, lists, tables, images of this conversation) for "
        "pdf and docx, `sheets` for xlsx. A `template` from list_templates applies the "
        "installation's design; `fields` fill the {{name}} placeholders of a docx or xlsx "
        "template.",
    ),
    "compare_documents": Tool(
        Effect.READ,
        "Compare two documents",
        "Compare two files of this conversation (PDF, Word, plain text): which passages "
        "were added, removed and changed. Also writes a Word file that marks the "
        "differences. A scan without a text layer cannot be compared.",
    ),
    "describe_access": Tool(Effect.READ, "Describe own access", "Describe own access."),
    "check_access": Tool(Effect.CHECK, "Check access", "Check access to resources."),
}
# Tools that act on the files of a session and so need one.
SESSION_TOOLS = frozenset(
    {"run_code", "run_code_online", "list_files", "create_document", "compare_documents"}
)
# Tools that start a run and are limited and audited as one.
RUN_TOOLS = frozenset(
    {"run_code", "run_code_online", "create_document", "compare_documents"}
)
VALIDATORS = {name: Draft202012Validator(schema) for name, schema in INPUT_SCHEMAS.items()}


class ToolError(Exception):
    """A refused or failed call: a kit error code, never a value. `status` is the HTTP
    status of the file endpoints where it differs from the code's default."""

    def __init__(
        self, code: str, retry_after: int | None = None, status: int | None = None
    ) -> None:
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after
        # A request that cannot be used is 400 here, not the class default 422.
        self.status = status or (400 if code == "PK-INPUT-001" else None)


class Unusable(Exception):
    """A failure the model or the person can act on: a tool result with `isError`."""

    def __init__(self, reason: str, detail: str, **extra: Any) -> None:
        super().__init__(reason)
        self.body = {"ok": False, "reason": reason, "detail": detail, **extra}


class Refused(Exception):
    """A request answered with a problem document instead of a result."""

    def __init__(self, status: int, envelope: Any) -> None:
        super().__init__(envelope.code)
        self.status = status
        self.envelope = envelope


# ── settings ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    tls_cert: Path | None
    tls_key: Path | None
    tls_ca: Path | None
    issuer: str
    jwks_url: str
    oidc_ca: tuple[Path, ...]
    allowlist: Path
    revocations_dir: Path | None
    outbox: Path
    audit_url: str
    audit_cert: Path
    audit_key: Path
    audit_ca: Path
    control: str
    egress: str
    egress_proxy: str
    # The hosts the operator allows code to reach; empty: no network at all.
    network: tuple[str, ...]
    executors: int
    timeout_seconds: int
    file_ttl_seconds: int
    store_bytes: int
    max_file: int
    session_bytes: int
    calls_per_minute: int
    templates: Path

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        def text(key: str, default: str = "") -> str:
            return env.get(key, "").strip() or default

        def required(key: str) -> str:
            value = text(key)
            if not value:
                raise ValueError(f"{key} is not set")
            return value

        def path(key: str) -> Path | None:
            value = text(key)
            return Path(value) if value else None

        def number(key: str, default: int, most: int) -> int:
            value = text(key, str(default))
            if not value.isdigit() or not 0 < int(value) <= most:
                raise ValueError(f"{key} must be a whole number from 1 to {most}")
            return int(value)

        host = text("SANDBOX_HOST", "0.0.0.0")  # noqa: S104 - reached inside the stack only
        cert, key = path("SANDBOX_TLS_CERT_FILE"), path("SANDBOX_TLS_KEY_FILE")
        if (cert is None) != (key is None):
            raise ValueError("SANDBOX_TLS_CERT_FILE and SANDBOX_TLS_KEY_FILE go together")
        if cert is None and host not in ("127.0.0.1", "::1"):
            raise ValueError("without a certificate the server listens on loopback only")
        network = tuple(
            h.strip() for h in text("SANDBOX_NETWORK_ALLOW").split(",") if h.strip()
        )
        store = number("SANDBOX_STORE_MB", 256, 16384)
        max_file = number("SANDBOX_MAX_FILE_MB", 20, 1024)
        session = number("SANDBOX_SESSION_MB", 100, 4096)
        if not max_file <= session <= store:
            raise ValueError(
                "SANDBOX_MAX_FILE_MB, SANDBOX_SESSION_MB and SANDBOX_STORE_MB must not "
                "decrease in this order"
            )
        return cls(
            host=host,
            port=number("SANDBOX_PORT", 8443, 65535),
            tls_cert=cert,
            tls_key=key,
            tls_ca=path("SANDBOX_TLS_CA_FILE"),
            issuer=required("OIDC_ISSUER"),
            jwks_url=text("OIDC_JWKS_URL"),
            oidc_ca=tuple(
                Path(p) for p in text("SANDBOX_OIDC_CA_FILES").split(",") if p.strip()
            ),
            allowlist=Path(required("SANDBOX_ALLOWLIST_FILE")),
            revocations_dir=path("SANDBOX_REVOCATIONS_DIR"),
            outbox=Path(required("SANDBOX_AUDIT_OUTBOX")),
            audit_url=required("SANDBOX_AUDIT_URL"),
            audit_cert=Path(required("SANDBOX_AUDIT_CERT_FILE")),
            audit_key=Path(required("SANDBOX_AUDIT_KEY_FILE")),
            audit_ca=Path(required("SANDBOX_AUDIT_CA_FILE")),
            control=text("SANDBOX_CONTROL_SOCKET", "/run/papaia-sandbox/control.sock"),
            egress=text("SANDBOX_EGRESS_SOCKET", "/run/papaia-sandbox/egress.sock"),
            egress_proxy=text("SANDBOX_EGRESS_PROXY", "egress-papaia-sandbox:3128"),
            network=network,
            executors=number("SANDBOX_EXECUTORS", 2, 16),
            timeout_seconds=number("SANDBOX_TIMEOUT_SECONDS", 60, 600),
            file_ttl_seconds=60 * number("SANDBOX_FILE_TTL_MINUTES", 240, 10080),
            store_bytes=store * MIB,
            max_file=max_file * MIB,
            session_bytes=session * MIB,
            calls_per_minute=number("SANDBOX_CALLS_PER_MINUTE", 30, 10000),
            templates=Path(text("SANDBOX_TEMPLATES_DIR", "/etc/papaia-sandbox/templates")),
        )


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError("non-standard JSON constant")


def parse_json(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _stamp(path: Path) -> tuple[int, int, int] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size, info.st_ino


def _utc() -> str:
    now = datetime.now(UTC)
    return f"{now.strftime('%Y-%m-%dT%H:%M:%S')}.{now.microsecond // 1000:03d}Z"


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def shown_text(raw: bytes, limit: int) -> str:
    """Output of a run as text a result can carry: at most `limit` bytes of UTF-8, control
    characters but newline and tab replaced."""
    text = _CONTROL.sub("\ufffd", raw.decode("utf-8", "replace"))
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    half = limit // 2
    head = encoded[:half].decode("utf-8", "ignore")
    tail = encoded[-half:].decode("utf-8", "ignore")
    return f"{head}\n[... cut ...]\n{tail}"


# ── the files of the sessions ───────────────────────────────────────────────


@dataclass(frozen=True)
class StoredFile:
    file_id: str
    name: str
    data: bytes
    sha256: str
    data_class: str
    created_at: str

    def entry(self) -> dict[str, Any]:
        return {
            "file_id": self.file_id,
            "name": self.name,
            "size": len(self.data),
            "media_type": media_type(self.name),
            "sha256": self.sha256,
            "data_class": self.data_class,
            "created_at": self.created_at,
        }


class Templates:
    """The templates the operator put into the installation: `<id>.pdf|docx|xlsx` in one
    folder, with an optional `<id>.yaml` beside it (title, description, margins_mm of a PDF
    letterhead). Read when asked for; no tool changes them."""

    def __init__(self, folder: Path, max_file: int) -> None:
        self._folder = folder
        self._max_file = max_file

    def _about(self, ident: str) -> dict[str, Any]:
        try:
            raw = (self._folder / f"{ident}.yaml").read_bytes()[:64 * 1024]
            found = yaml.safe_load(raw.decode("utf-8"))
        except FileNotFoundError:
            return {}  # a template needs no settings
        except Exception:
            # PyYAML raises more than its own errors: ValueError for a date that does not
            # exist, KeyError for a wrong tag. Any of them means the template has no settings.
            _log.warning("the settings of the template %s cannot be read", ident)
            return {}
        return found if isinstance(found, dict) else {}

    def _path(self, ident: str, kind: str) -> Path | None:
        if not TEMPLATE_ID.fullmatch(ident) or kind not in TEMPLATE_FORMATS:
            return None
        path = self._folder / f"{ident}.{kind}"
        try:
            usable = path.is_file() and path.stat().st_size <= self._max_file
        except OSError:
            return None
        return path if usable else None

    def list(self) -> list[dict[str, str]]:
        try:
            names = sorted(os.listdir(self._folder))
        except OSError as error:
            _log.warning("the templates cannot be listed: %s", type(error).__name__)
            return []
        found = []
        for name in names:
            ident, _, kind = name.rpartition(".")
            path = self._path(ident, kind)
            if path is None:
                continue
            if not os.access(path, os.R_OK):
                _log.warning("the template %s is not readable for the server", name)
                continue
            about = self._about(ident)
            found.append(
                {
                    "id": ident,
                    "format": kind,
                    "title": str(about.get("title") or ident)[:200],
                    "description": str(about.get("description") or "")[:500],
                }
            )
        return found[:MAX_TEMPLATES]

    def load(self, ident: str, kind: str) -> tuple[bytes, dict[str, float]] | None:
        """(the file, the page margins its settings name)."""
        path = self._path(ident, kind)
        if path is None:
            return None
        try:
            data = path.read_bytes()
        except OSError:
            return None
        margins = self._about(ident).get("margins_mm")
        kept = {
            side: float(value)
            for side, value in (margins.items() if isinstance(margins, dict) else ())
            if side in ("top", "bottom", "left", "right")
            and type(value) in (int, float)
            and 0 <= value <= 150
        }
        return data, kept


class Store:
    """The files of every session in memory. A session is (sub, session id); nothing is
    reached without both, so one person never reads another's file."""

    def __init__(
        self,
        total: int,
        per_session: int,
        per_file: int,
        ttl: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._total = total
        self._per_session = per_session
        self._per_file = per_file
        # One person holds at most half of the store.
        self._per_person = max(per_session, total // 2)
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        # Ordered by last use: the first entry is evicted first when the store is full.
        self._sessions: dict[tuple[str, str], dict[str, StoredFile]] = {}
        self._used: dict[tuple[str, str], float] = {}

    def _size(self, key: tuple[str, str]) -> int:
        return sum(len(f.data) for f in self._sessions.get(key, {}).values())

    def _drop(self, key: tuple[str, str]) -> None:
        self._sessions.pop(key, None)
        self._used.pop(key, None)

    def _expire(self) -> None:
        now = self._clock()
        for key, used in list(self._used.items()):
            if now - used > self._ttl:
                self._drop(key)

    def _touch(self, key: tuple[str, str]) -> None:
        files = self._sessions.pop(key, {})
        self._sessions[key] = files
        self._used[key] = self._clock()

    def expire(self) -> None:
        with self._lock:
            self._expire()

    def files(self, sub: str, session: str) -> list[StoredFile]:
        key = (sub, session)
        with self._lock:
            self._expire()
            if key not in self._sessions:
                return []
            self._touch(key)
            return list(self._sessions[key].values())

    def get(self, sub: str, session: str, file_id: str) -> StoredFile | None:
        return next((f for f in self.files(sub, session) if f.file_id == file_id), None)

    def delete(self, sub: str, session: str, file_id: str) -> bool:
        key = (sub, session)
        with self._lock:
            self._expire()
            files = self._sessions.get(key, {})
            for name, stored in files.items():
                if stored.file_id == file_id:
                    del files[name]
                    self._touch(key)
                    return True
        return False

    def put(
        self, sub: str, session: str, name: str, data: bytes, data_class: str
    ) -> StoredFile | None:
        """Store a file, replacing one of the same name; None where a limit refuses it."""
        key = (sub, session)
        stored = StoredFile(
            file_id=f"f_{uuid.uuid4().hex}",
            name=name,
            data=data,
            sha256=hashlib.sha256(data).hexdigest(),
            data_class=data_class,
            created_at=_utc(),
        )
        with self._lock:
            self._expire()
            files = self._sessions.get(key, {})
            old = len(files[name].data) if name in files else 0
            if (
                len(data) > self._per_file
                or (name not in files and len(files) >= MAX_SESSION_FILES)
                or self._size(key) - old + len(data) > self._per_session
            ):
                return None
            mine = sum(self._size(k) for k in self._sessions if k[0] == sub)
            if mine - old + len(data) > self._per_person:
                return None
            # Full: the sessions unused the longest go; their owners' clients upload again.
            total = sum(self._size(k) for k in self._sessions)
            for other in list(self._sessions):
                if total - old + len(data) <= self._total:
                    break
                if other != key:
                    total -= self._size(other)
                    self._drop(other)
            if total - old + len(data) > self._total:
                return None
            self._touch(key)
            self._sessions[key][name] = stored
        return stored


# ── executors ───────────────────────────────────────────────────────────────


class Busy(Exception):
    """Every executor is taken, or all that one person may take."""


class NoExecutor(Exception):
    """No executor is connected, or one failed on the job."""


class Pool:
    """The executors: each connects to the control socket and takes one job at a time.
    At most `size` connections are held; a further one is closed at once."""

    def __init__(self, path: str, size: int, max_file: int, max_total: int) -> None:
        self._path = path
        self._size = size
        self._max_file = max(max_file, MAX_STREAM)
        self._max_total = max_total + 2 * MAX_STREAM
        self._idle: queue.Queue[socket.socket] = queue.Queue()
        self._connected = 0
        self._lock = threading.Lock()
        self._listener: socket.socket | None = None

    @property
    def connected(self) -> int:
        return self._connected

    def start(self) -> None:
        self._listener = listen_unix(self._path, self._size + 1)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        assert self._listener  # noqa: S101
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                if self._connected >= self._size:
                    connection.close()
                    continue
                self._connected += 1
            threading.Thread(target=self._greet, args=(connection,), daemon=True).start()

    def _greet(self, connection: socket.socket) -> None:
        try:
            connection.settimeout(10)
            header, _ = protocol.receive_message(connection, 0, 0)
            if header.get("type") != "hello" or header.get("protocol") != protocol.PROTOCOL:
                raise protocol.ProtocolError("unknown executor")
        except (OSError, protocol.ProtocolError) as error:
            _log.warning("an executor was refused: %s", type(error).__name__)
            self._lose(connection)
            return
        _log.info("an executor is connected")
        self._idle.put(connection)

    def _lose(self, connection: socket.socket) -> None:
        connection.close()
        with self._lock:
            self._connected -= 1

    def _take(self, wait: float) -> socket.socket:
        deadline = time.monotonic() + wait
        while True:
            try:
                connection = self._idle.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                if self._connected == 0:
                    raise NoExecutor from None
                raise Busy from None
            # An idle executor sends nothing: something to read means it is gone.
            if not select.select([connection], [], [], 0)[0]:
                return connection
            self._lose(connection)

    def run(
        self, header: dict[str, Any], blobs: Sequence[bytes], seconds: float
    ) -> tuple[dict[str, Any], list[bytes]]:
        """One job on one executor. A job that was sent is never sent again: it may be
        what brought the executor down."""
        connection = self._take(QUEUE_SECONDS)
        try:
            connection.settimeout(seconds + REPLY_MARGIN)
            protocol.send_message(connection, header, blobs)
            reply, attached = protocol.receive_message(
                connection, self._max_file, self._max_total
            )
            if reply.get("type") != "result":
                raise protocol.ProtocolError("not a result")
        except (OSError, protocol.ProtocolError) as error:
            _log.warning("a job failed on its executor: %s", type(error).__name__)
            self._lose(connection)
            raise NoExecutor from None
        self._idle.put(connection)
        return reply, attached


def listen_unix(path: str, backlog: int) -> socket.socket:
    """A listening Unix socket at `path` for the owner and group alone."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o660)
    server.listen(backlog)
    return server


def pipe(left: socket.socket, right: socket.socket, idle: float = 60.0) -> None:
    """Pass bytes both ways until both ends are done or nothing moves for `idle` seconds."""
    with selectors.DefaultSelector() as selector:
        selector.register(left, selectors.EVENT_READ, right)
        selector.register(right, selectors.EVENT_READ, left)
        while selector.get_map():
            events = selector.select(idle)
            if not events:
                return
            for key, _ in events:
                data = key.fileobj.recv(65536)
                if data:
                    key.data.sendall(data)
                else:
                    selector.unregister(key.fileobj)
                    try:
                        key.data.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass


class EgressRelay:
    """With the network allowed only: connections of an executor's relay are passed to
    papaia-egress, which holds the allow list, refuses internal addresses and records each
    connection. The gateway reads nothing of them."""

    def __init__(self, path: str, proxy: str) -> None:
        self._path = path
        host, _, port = proxy.rpartition(":")
        self._proxy = (host, int(port))
        self._slots = threading.BoundedSemaphore(32)

    def start(self) -> None:
        listener = listen_unix(self._path, 32)
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    def _accept(self, listener: socket.socket) -> None:
        while True:
            client, _ = listener.accept()
            if not self._slots.acquire(blocking=False):
                client.close()
                continue
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        try:
            with client, socket.create_connection(self._proxy, timeout=10) as out:
                out.settimeout(None)
                pipe(client, out)
        except OSError as error:
            _log.warning("the exit could not be reached: %s", type(error).__name__)
        finally:
            self._slots.release()


# ── outgoing connections, revocation, rate limit, audit ─────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def jwks_fetcher(settings: Settings) -> Callable[[], object]:
    context = ssl.create_default_context()
    for bundle in settings.oidc_ca:
        if bundle.is_file():
            context.load_verify_locations(cafile=str(bundle))
    # No proxy from the environment and no redirect: each call reaches the named service.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=context),
    )

    def get(url: str) -> Any:
        with opener.open(url, timeout=5) as response:
            raw = response.read(MAX_JWKS + 1)
        if len(raw) > MAX_JWKS:
            raise ValueError("answer too large")
        return parse_json(raw)

    def fetch() -> object:
        url = settings.jwks_url
        if not url:
            found = get(settings.issuer.rstrip("/") + "/.well-known/openid-configuration")
            url = found.get("jwks_uri") if isinstance(found, dict) else None
            if not isinstance(url, str) or not url.startswith("https://"):
                raise ValueError("the discovery document names no https jwks_uri")
        return get(url)

    return fetch


class RevocationFiles:
    """The signed revocation list of papaia-lifecycle from the mounted state volume
    (docs/lifecycle.md, "The revocation list"). A pair that does not verify keeps the
    previous list."""

    def __init__(self, folder: Path | None) -> None:
        self._folder = folder
        self._list: RevocationList | None = None
        self._read_at: float | None = None
        self._lock = threading.Lock()

    def current(self) -> RevocationList | None:
        if self._folder is None:
            return None
        with self._lock:
            now = time.monotonic()
            if self._read_at is None or now - self._read_at >= 5.0:
                self._read_at = now
                self._load(self._folder)
            return self._list

    def age(self) -> float | None:
        current = self.current()
        return None if current is None else time.time() - current.issued_at

    def fresh(self) -> bool:
        age = self.age()
        return age is not None and age <= REVOCATION_MAX_AGE

    def _load(self, folder: Path) -> None:
        def read(name: str, limit: int) -> bytes:
            with open(folder / name, "rb") as handle:
                raw = handle.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("too large")
            return raw

        try:
            data = read("revocations.json", 16 * MIB)
            signature = read("revocations.json.sig", 64)
            public = load_pem_public_key(read("revocations.pub.pem", 4096))
            if not isinstance(public, Ed25519PublicKey):
                raise ValueError("not an Ed25519 key")
            public.verify(signature, data)
            self._list = RevocationList.from_dict(parse_json(data))
        except FileNotFoundError:
            pass  # papaia-lifecycle is off or has not written yet
        except (OSError, ValueError, TypeError, InvalidSignature) as error:
            _log.warning("revocation list not usable: %s", type(error).__name__)


class RateLimit:
    """At most `per_minute` calls of one person within 60 s."""

    def __init__(self, per_minute: int) -> None:
        self._per_minute = per_minute
        self._seen: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def take(self, person: str) -> int | None:
        """None when the call may run, else the seconds to wait."""
        now = time.monotonic()
        with self._lock:
            if len(self._seen) > 4096:
                self._seen = {k: v for k, v in self._seen.items() if v and v[-1] > now - 60}
            calls = self._seen.setdefault(person, deque())
            while calls and calls[0] <= now - 60:
                calls.popleft()
            if len(calls) >= self._per_minute:
                return max(1, int(calls[0] + 60 - now) + 1)
            calls.append(now)
            return None


class Places:
    """The runs one person has at the same time: all executors but one, so that another
    person finds one free; with a single executor that cannot be. A further run of the
    person waits for a place as a run waits for an executor."""

    def __init__(self, executors: int) -> None:
        self._share = max(1, executors - 1)
        self._held: dict[str, int] = {}
        self._left = threading.Condition()

    @contextlib.contextmanager
    def held(self, person: str, wait: float) -> Iterator[None]:
        with self._left:
            if not self._left.wait_for(lambda: self._held.get(person, 0) < self._share, wait):
                raise Busy
            self._held[person] = self._held.get(person, 0) + 1
        try:
            yield
        finally:
            with self._left:
                self._held[person] -= 1
                if not self._held[person]:
                    del self._held[person]
                self._left.notify_all()


class _Transport:
    """The ingest transport, rebuilt when a certificate file is replaced."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._files = (settings.audit_cert, settings.audit_key, settings.audit_ca)
        self._stamps: tuple[object, ...] | None = None
        self._transport: HttpsIngestTransport | None = None

    def send(self, body: bytes) -> bytes:
        stamps = tuple(_stamp(path) for path in self._files)
        if self._transport is None or stamps != self._stamps:
            try:
                self._transport = HttpsIngestTransport(
                    cert_file=self._settings.audit_cert,
                    key_file=self._settings.audit_key,
                    ca_file=self._settings.audit_ca,
                    url=self._settings.audit_url,
                )
            except ValueError:
                # The rows stay in the outbox until the certificate is there.
                raise IngestError("tls", "client certificate not usable") from None
            self._stamps = stamps
        return self._transport.send(body)


class Audit:
    """The outbox of the source `mcp-sandbox`."""

    def __init__(self, settings: Settings) -> None:
        self._probe = settings.outbox.with_name("writable.probe")
        self.writer = FileAuditWriter(settings.outbox, _Transport(settings), source=SOURCE)
        # Whether the last row could not be stored; health reports it until one is.
        self.failed = False

    def writable(self) -> bool:
        """A synced write next to the outbox and a read of it, so a full or read-only
        volume is seen before anything runs."""
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            handle = os.open(self._probe, flags, 0o600)
            try:
                os.write(handle, bytes(16 * 1024))
                os.fsync(handle)
            finally:
                os.close(handle)
            self.writer.status()
        except (sqlite3.Error, OSError, OutboxError) as error:
            _log.error("the audit outbox cannot be written: %s", type(error).__name__)
            return False
        return True

    def record(self, row: Mapping[str, Any]) -> bool:
        try:
            self.writer.record(row)
        except (sqlite3.Error, OSError, OutboxError, AuditEventError) as error:
            _log.error("an audit row could not be stored: %s", type(error).__name__)
            self.failed = True
            return False
        self.failed = False
        return True


# ── the server ──────────────────────────────────────────────────────────────


def check_reply(reply: Mapping[str, Any], attached: list[bytes]) -> None:
    """An executor's reply is checked like any input, before anything of it is kept."""
    status = reply.get("status")
    names = reply.get("files")
    code = reply.get("exit_code")
    if status == "unavailable":
        raise NoExecutor
    if (
        status not in ("finished", "timeout", "memory", "killed")
        or not (code is None or type(code) is int)
        or type(reply.get("duration_ms")) is not int
        or not isinstance(names, list)
        or not isinstance(reply.get("notes"), list)
        or len(attached) != len(names) + 2
        or len(names) > MAX_SESSION_FILES
        or not all(protocol.valid_name(n) for n in names)
        or len(set(names)) != len(names)
    ):
        raise protocol.ProtocolError("result refused")


def document_answer(
    expect: Mapping[str, Any], reply: Mapping[str, Any], output: bytes
) -> dict[str, Any]:
    """The answer of documents.py from the output of its run; checked like any input,
    before anything of the run is kept."""
    status = reply["status"]
    if status != "finished" or reply["exit_code"] != 0:
        reason = status if status != "finished" else "failed"
        raise Unusable(reason, "The document could not be processed within the limits.")
    try:
        answer = json.loads(shown_text(output, STDOUT_MAX).strip().rsplit("\n", 1)[-1])
    except (ValueError, RecursionError):
        raise protocol.ProtocolError("answer refused") from None
    if not isinstance(answer, dict):
        raise protocol.ProtocolError("answer refused")
    if answer.get("ok") is not True:
        raise Unusable(str(answer.get("reason"))[:40], str(answer.get("detail"))[:300])
    if expect["op"] == "compare":
        summary, changes = answer.get("summary"), answer.get("changes")
        if (
            not isinstance(summary, dict)
            or not all(type(summary.get(k)) is int for k in SUMMARY_KEYS)
            or not isinstance(changes, list)
            or not all(isinstance(c, dict) for c in changes)
        ):
            raise protocol.ProtocolError("answer refused")
    return answer


def document_payload(
    expect: Mapping[str, Any], answer: Mapping[str, Any], run: Mapping[str, Any]
) -> dict[str, Any]:
    """The result of a document operation from its checked answer and from what the run
    kept (`files`) and says about it (`notes`)."""
    entries = {entry["name"]: entry for entry in run["files"]}
    own = answer.get("notes")
    notes = [str(n)[:300] for n in own[:10]] if isinstance(own, list) else []
    # Why a file of the run was not kept stands in the notes of the run.
    notes += run["notes"][:10]
    if expect["op"] == "create":
        entry = entries.get(expect["file"])
        if entry is None:
            raise Unusable("failed", " ".join(["The file was not kept.", *notes])[:600])
        return {"ok": True, "file": entry, "notes": notes}
    report = entries.get(str(answer.get("report")))
    return {
        "ok": True,
        "summary": {k: answer["summary"][k] for k in SUMMARY_KEYS},
        "changes": answer["changes"],
        "truncated": bool(answer.get("truncated")),
        "notes": notes,
        **({"report": report} if report else {}),
    }


@dataclass(frozen=True)
class Caller:
    """A request the check chain admitted."""

    principal: Principal
    released: frozenset[Effect]
    cid: str
    route_class: str | None


class App:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.audit = Audit(settings)
        self.keys = JwksCache(jwks_fetcher(settings))
        self.revocations = RevocationFiles(settings.revocations_dir)
        self.halt = HaltGuard.from_env()
        self.runs = RateLimit(settings.calls_per_minute)
        self.places = Places(settings.executors)
        self.transfers = RateLimit(4 * settings.calls_per_minute)
        self.uploads = threading.BoundedSemaphore(MAX_UPLOADS)
        self.store = Store(
            settings.store_bytes,
            settings.session_bytes,
            settings.max_file,
            settings.file_ttl_seconds,
        )
        self.pool = Pool(
            settings.control, settings.executors, settings.max_file, settings.session_bytes
        )
        self.templates = Templates(settings.templates, settings.max_file)
        self._chain: CheckChain | None = None
        self._allowlist: AzpAllowList = AzpAllowList({})
        self._allowlist_stamp: object = None
        self._lock = threading.Lock()

    def start(self) -> None:
        self.pool.start()
        if self.settings.network:
            EgressRelay(self.settings.egress, self.settings.egress_proxy).start()
        else:
            Path(self.settings.egress).unlink(missing_ok=True)

    # -- authorisation -----------------------------------------------------

    def chain(self) -> tuple[CheckChain, AzpAllowList]:
        """The check chain over the current allow list; without a usable list nobody is
        released."""
        stamp = _stamp(self.settings.allowlist)
        with self._lock:
            if self._chain is None or stamp != self._allowlist_stamp:
                try:
                    allowlist = AzpAllowList.from_file(self.settings.allowlist)
                except (OSError, ValueError) as error:
                    _log.warning("no usable allow list: %s", type(error).__name__)
                    allowlist = AzpAllowList({})
                config = ServerConfig(
                    audience=AUDIENCE,
                    issuer=self.settings.issuer,
                    # Exactly the own audience, from whatever client.
                    trust=Trust.ADDON,
                    writer=SOURCE,
                    allowlist=allowlist,
                )
                listed = self.settings.revocations_dir is not None
                self._chain = CheckChain(
                    config,
                    self.keys,
                    audit=self._audit_refusal,
                    revocations=self.revocations.current if listed else None,
                )
                self._allowlist, self._allowlist_stamp = allowlist, stamp
            return self._chain, self._allowlist

    def _audit_refusal(self, row: dict[str, Any]) -> None:
        try:
            self.audit.writer.record(row)
        except AuditEventError:
            # Without a verified token there is no identity, and a row needs one.
            _log.info("request refused before the caller was known (%s)", row.get("error_code"))

    def admit(self, headers: Mapping[str, str], operation: str, effect: Effect) -> Caller:
        """The check chain for one operation; AuthzDenied or Refused."""
        chain, allowlist = self.chain()
        principal = chain.check(
            bearer_token(headers.get("Authorization")) or "",
            Request(
                catalog_id=CATALOG_ID,
                operation=operation,
                effect=effect,
                roles=frozenset({ROLE}),
                correlation_id=_correlation_id(headers),
            ),
        )
        # With papaia-lifecycle on, a list that is missing or old could let a withdrawn
        # account through: nothing is answered then.
        if self.settings.revocations_dir is not None and not self.revocations.fresh():
            self.audit.record(
                self._row(principal, operation, effect, principal.correlation_id, "denied",
                          "PK-UPSTREAM-001")
            )
            envelope = self.envelope("PK-UPSTREAM-001", headers, principal.correlation_id)
            raise Refused(envelope.status, envelope)
        route = (headers.get(ROUTE_CLASS_HEADER) or "").strip() or None
        if route is not None and route not in data_classes.ids():
            # A limit that cannot be read is not "no limit".
            envelope = self.envelope("PK-CLASS-001", headers, principal.correlation_id)
            self.audit.record(
                self._row(principal, operation, effect, principal.correlation_id, "denied",
                          "PK-CLASS-001")
            )
            raise Refused(envelope.status, envelope)
        return Caller(
            principal,
            allowlist.effects(AUDIENCE, principal.azp) or frozenset(),
            principal.correlation_id,
            route,
        )

    def _row(
        self,
        principal: Principal,
        operation: str,
        effect: Effect,
        cid: str,
        result: str,
        code: str | None = None,
    ) -> dict[str, Any]:
        row: dict[str, Any] = {
            "format": "papaia.audit/1",
            "time": _utc(),
            "writer": SOURCE,
            "result": result,
            "event": "operation",
            **principal.audit_fields(),
            "correlation_id": cid,
            "catalog_id": CATALOG_ID,
            "operation": operation,
            "effect": effect.value,
        }
        if code is not None:
            row["error_code"] = code
        return row

    def record(
        self, caller: Caller, operation: str, effect: Effect, result: str, code: str | None = None
    ) -> bool:
        return self.audit.record(
            self._row(caller.principal, operation, effect, caller.cid, result, code)
        )

    def envelope(
        self,
        code: str,
        headers: Mapping[str, str],
        cid: str | None = None,
        retry_after: int | None = None,
        status: int | None = None,
    ) -> Any:
        preferred = (headers.get("Accept-Language") or "").lower()
        return build_envelope(
            code,
            correlation_id=cid or _correlation_id(headers),
            lang="en" if preferred.startswith("en") else "de",
            retry_after=retry_after,
            status=status,
        )

    # -- files (HTTP) ------------------------------------------------------

    def upload(
        self, caller: Caller, session: str, name: str, data: bytes, data_class: str
    ) -> StoredFile:
        if not self.audit.writable():
            raise ToolError("PK-UPSTREAM-001")
        stored = self.store.put(caller.principal.sub, session, name, data, data_class)
        if stored is None:
            self.record(caller, "upload_file", Effect.READ, "denied", "PK-INPUT-001")
            raise ToolError("PK-INPUT-001", status=422)
        if not self.record(caller, "upload_file", Effect.READ, "allowed"):
            self.store.delete(caller.principal.sub, session, stored.file_id)
            raise ToolError("PK-UPSTREAM-001")
        return stored

    def download(self, caller: Caller, session: str, file_id: str) -> StoredFile:
        stored = self.store.get(caller.principal.sub, session, file_id)
        if stored is None:
            self.record(caller, "download_file", Effect.READ, "denied", "PK-ACCESS-001")
            raise ToolError("PK-ACCESS-001")
        if caller.route_class and exceeds(stored.data_class, caller.route_class):
            self.record(caller, "download_file", Effect.READ, "denied", "PK-CLASS-001")
            raise ToolError("PK-CLASS-001")
        if not self.record(caller, "download_file", Effect.READ, "allowed"):
            raise ToolError("PK-UPSTREAM-001")
        return stored

    def remove(self, caller: Caller, session: str, file_id: str) -> None:
        if self.store.get(caller.principal.sub, session, file_id) is None:
            self.record(caller, "delete_file", Effect.READ, "denied", "PK-ACCESS-001")
            raise ToolError("PK-ACCESS-001")
        # The row first: a file whose deletion cannot be recorded stays.
        if not self.record(caller, "delete_file", Effect.READ, "allowed"):
            raise ToolError("PK-UPSTREAM-001")
        self.store.delete(caller.principal.sub, session, file_id)

    def listing(self, caller: Caller, session: str) -> list[StoredFile]:
        """The files of a session for the file endpoint: bounded by the route class and
        recorded, like the tool list_files."""
        files, _ = self.files_of(caller, "list_files", session, {})
        if not self.record(caller, "list_files", TOOLS["list_files"].effect, "allowed"):
            raise ToolError("PK-UPSTREAM-001")
        return files

    # -- MCP ---------------------------------------------------------------

    def tools_of(self, released: frozenset[Effect]) -> list[dict[str, Any]]:
        listed = []
        for name, tool in TOOLS.items():
            if name == "run_code_online" and (
                not self.settings.network or tool.effect not in released
            ):
                continue
            listed.append(
                {
                    "name": name,
                    "title": tool.title,
                    "description": tool.description,
                    "inputSchema": INPUT_SCHEMAS[name],
                    "outputSchema": {"type": "object"},
                    "annotations": {
                        "readOnlyHint": tool.effect is not Effect.WRITE,
                        "openWorldHint": name == "run_code_online",
                    },
                }
            )
        return listed

    def handle(self, headers: Mapping[str, str], message: Any) -> tuple[int, Any]:
        """(HTTP status, JSON body or None) of one JSON-RPC message; AuthzDenied when the
        chain refuses it."""
        malformed = (
            not isinstance(message, dict)
            or not set(message) <= JSONRPC_KEYS
            or message.get("jsonrpc") != "2.0"
            or not isinstance(message.get("method"), str)
            or not isinstance(message.get("params") or {}, dict)
        )
        if malformed:
            raise Refused(400, self.envelope("PK-INPUT-001", headers))
        method: str = message["method"]
        params: dict[str, Any] = message.get("params") or {}
        name = params.get("name") if method == "tools/call" else None
        tool = TOOLS.get(name) if isinstance(name, str) else None
        if tool is not None:
            operation, effect = str(name), tool.effect
        else:
            operation = method.replace("/", "_")
            operation = operation if OPERATION_NAME.fullmatch(operation) else "unknown"
            effect = Effect.READ
        caller = self.admit(headers, operation, effect)
        if "id" not in message:
            return 202, None
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
        if method == "initialize":
            asked = params.get("protocolVersion")
            reply["result"] = {
                "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[1],
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": os.environ.get("SANDBOX_VERSION", "0"),
                },
            }
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/list":
            reply["result"] = {"tools": self.tools_of(caller.released)}
        elif method == "tools/call":
            reply.update(self._reply(headers, caller, params))
        else:
            reply["error"] = {"code": -32601, "message": "method not found"}
        return 200, reply

    def _reply(
        self, headers: Mapping[str, str], caller: Caller, params: Mapping[str, Any]
    ) -> dict[str, Any]:
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        cid = meta.get("correlation_id")
        if is_valid_correlation_id(cid):
            caller = replace(caller, cid=cid)
        name = params.get("name")
        data_class: str | None = None
        try:
            if not isinstance(name, str) or name not in TOOLS:
                raise ToolError("PK-CONTRACT-001")
            payload, data_class = self.call(caller, name, params.get("arguments", {}), meta)
            failed = False
        except Unusable as error:
            payload, failed = error.body, True
        except ToolError as error:
            envelope = self.envelope(error.code, headers, caller.cid, error.retry_after)
            code = -32602 if error.code == "PK-INPUT-001" else -32000
            return {
                "error": {"code": code, "message": envelope.message, "data": envelope.to_dict()}
            }
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
        }
        if failed:
            result["isError"] = True
        if data_class:
            result["_meta"] = {DATA_CLASS_META: data_class}
        return {"result": result}

    def call(
        self, caller: Caller, name: str, arguments: object, meta: Mapping[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        """(result, data class of it) of one tool call."""
        valid = isinstance(arguments, dict) and not any(VALIDATORS[name].iter_errors(arguments))
        session = meta.get(SESSION_META)
        if name in SESSION_TOOLS and not (
            isinstance(session, str) and SESSION_ID.fullmatch(session)
        ):
            valid = False
        if not valid:
            if name in RUN_TOOLS:
                self.record(caller, name, TOOLS[name].effect, "denied", "PK-INPUT-001")
            raise ToolError("PK-INPUT-001")
        assert isinstance(arguments, dict)  # noqa: S101 - validated
        if name == "describe_access":
            scopes = (
                [{"resource_type": "sandbox", "ids_or_pattern": "*", "rights": ["read"]}]
                if Effect.READ in caller.released
                else []
            )
            return {"scopes": scopes, "as_of": _utc()}, None
        if name == "check_access":
            allowed = arguments["right"] == "read" and Effect.READ in caller.released
            results = [
                {"type": item["type"], "id": item["id"], "allowed": allowed}
                for item in arguments["resources"]
            ]
            return {"results": results}, None
        assert isinstance(session, str)  # noqa: S101 - checked above
        return self.run_tool(caller, name, arguments, session, meta)

    def files_of(
        self, caller: Caller, name: str, session: str, meta: Mapping[str, Any]
    ) -> tuple[list[StoredFile], str]:
        """The files of the session and their highest class. The files the caller expects
        must still be there, and none may be above the class the result goes to."""
        files = self.store.files(caller.principal.sub, session)
        expected = meta.get(FILES_META, [])
        if not isinstance(expected, list) or not all(
            isinstance(i, str) and FILE_ID.fullmatch(i) for i in expected
        ):
            self.record(caller, name, TOOLS[name].effect, "denied", "PK-INPUT-001")
            raise ToolError("PK-INPUT-001")
        present = {f.file_id for f in files}
        missing = [i for i in expected if i not in present][:MAX_SESSION_FILES]
        if missing:
            self.record(caller, name, TOOLS[name].effect, "denied", "PK-ACCESS-001")
            raise Unusable(
                "files_expired",
                "Files of this conversation are no longer in the sandbox: upload them again.",
                missing=missing,
            )
        data_class = highest([f.data_class for f in files])
        if caller.route_class and files and exceeds(data_class, caller.route_class):
            self.record(caller, name, TOOLS[name].effect, "denied", "PK-CLASS-001")
            raise ToolError("PK-CLASS-001")
        return files, data_class

    def run_tool(
        self,
        caller: Caller,
        name: str,
        arguments: Mapping[str, Any],
        session: str,
        meta: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str]:
        tool = TOOLS[name]
        if name == "list_templates":
            if not self.record(caller, name, tool.effect, "allowed"):
                raise ToolError("PK-UPSTREAM-001")
            return {"templates": self.templates.list()}, "internal"
        files, data_class = self.files_of(caller, name, session, meta)
        if name == "list_files":
            if not self.record(caller, name, tool.effect, "allowed"):
                raise ToolError("PK-UPSTREAM-001")
            return {"files": [f.entry() for f in files]}, data_class

        def refuse(code: str, retry_after: int | None = None) -> ToolError:
            self.record(caller, name, tool.effect, "denied", code)
            return ToolError(code, retry_after)

        online = name == "run_code_online"
        if online and not self.settings.network:
            raise refuse("PK-CONTRACT-001")
        # A run with the network could send what it reads: only files up to the maximum
        # of the operation (exposes.yaml) go into it.
        if online and files and exceeds(data_class, ONLINE_MAX_CLASS):
            raise refuse("PK-CLASS-001")
        if online and self.halt.halted():
            raise refuse("PK-HALT-001")
        wait = self.runs.take(caller.principal.sub)
        if wait is not None:
            raise refuse("PK-RATE-001", wait)
        # Nothing runs while its row could not be stored.
        if not self.audit.writable():
            raise ToolError("PK-UPSTREAM-001")
        limit = self.settings.timeout_seconds
        document: dict[str, Any] = {}
        if name in ("create_document", "compare_documents"):
            try:
                document, request, files, extra = (
                    self.creation(arguments, files)
                    if name == "create_document"
                    else self.comparison(arguments, files)
                )
            except Unusable:
                self.record(caller, name, tool.effect, "denied", "PK-INPUT-001")
                raise
            seconds, mode = limit, "document"
            blobs = [request, *(f.data for f in files), *extra.values()]
        else:
            seconds = min(arguments.get("timeout_seconds", limit), limit)
            mode, extra = "code", {}
            blobs = [arguments["code"].encode("utf-8", "replace"), *(f.data for f in files)]
        header = {
            "type": "job",
            "id": caller.cid,
            "mode": mode,
            "seconds": seconds,
            "network": online,
            "files": [f.name for f in files],
            **({"extra": list(extra)} if extra else {}),
        }
        try:
            with self.places.held(caller.principal.sub, QUEUE_SECONDS):
                reply, attached = self.pool.run(header, blobs, seconds)
                check_reply(reply, attached)
                answer: dict[str, Any] = {}
                failure: Unusable | None = None
                if document:
                    try:
                        answer = document_answer(document, reply, attached[0])
                    except Unusable as unusable:
                        # The run happened; what it was given could not be processed.
                        failure = unusable
                # The row first: a run that cannot be recorded leaves the session as it was.
                if not self.record(caller, name, tool.effect, "allowed"):
                    raise ToolError("PK-UPSTREAM-001")
                if failure:
                    raise failure
                payload = self.result(reply, attached, caller, session, data_class)
                if document:
                    payload = document_payload(document, answer, payload)
        except Busy:
            raise refuse("PK-RATE-001", 5) from None
        except (NoExecutor, protocol.ProtocolError):
            self.record(caller, name, tool.effect, "error", "PK-UPSTREAM-001")
            raise ToolError("PK-UPSTREAM-001") from None
        return payload, data_class

    def creation(
        self, arguments: Mapping[str, Any], files: list[StoredFile]
    ) -> tuple[dict[str, Any], bytes, list[StoredFile], dict[str, bytes]]:
        """(what to expect back, the request, the files and the template the job gets)."""
        kind = arguments["format"]
        output = arguments["name"]
        if not output.lower().endswith(f".{kind}"):
            output = f"{output}.{kind}"
        if not protocol.valid_name(output):
            raise Unusable("arguments", "`name` is not a usable file name.")
        wrong = "content" if kind == "xlsx" else "sheets"
        if wrong in arguments:
            raise Unusable("arguments", f"`{wrong}` does not belong to a {kind} file.")
        for number, block in enumerate(arguments.get("content", []), start=1):
            needed = BLOCK_NEEDS.get(block["type"])
            if needed and needed not in block:
                raise Unusable(
                    "arguments", f"Block {number} ({block['type']}) needs `{needed}`."
                )
        wanted = {
            block["file"] for block in arguments.get("content", []) if block["type"] == "image"
        }
        present = [f for f in files if f.name in wanted]
        missing = sorted(wanted - {f.name for f in present})
        if missing:
            raise Unusable(
                "missing_file",
                "An image is not a file of this conversation.",
                missing=missing[:20],
            )
        request = {
            key: arguments[key]
            for key in ("format", "title", "fields", "content", "sheets")
            if key in arguments
        }
        request.update(op="create", name=output)
        extra: dict[str, bytes] = {}
        if "template" in arguments:
            found = self.templates.load(arguments["template"], kind)
            if found is None:
                raise Unusable(
                    "unknown_template", f"There is no {kind} template of that name."
                )
            data, margins = found
            extra[f"template.{kind}"] = data
            request.update(template=f"template.{kind}", margins_mm=margins)
        expect = {"op": "create", "file": output}
        return expect, _request_bytes(request), present, extra

    def comparison(
        self, arguments: Mapping[str, Any], files: list[StoredFile]
    ) -> tuple[dict[str, Any], bytes, list[StoredFile], dict[str, bytes]]:
        chosen = []
        for side in ("old", "new"):
            wanted = arguments[side]
            found = next(
                (f for f in files if wanted in (f.file_id, f.name)), None
            )
            if found is None:
                raise Unusable(
                    "missing_file", "A document is not a file of this conversation.",
                    missing=[wanted],
                )
            if not found.name.lower().endswith(COMPARED):
                raise Unusable("format", "Only PDF, Word and plain text files are compared.")
            chosen.append(found)
        request = {
            "op": "compare",
            "old": chosen[0].name,
            "new": chosen[1].name,
            "language": arguments.get("language", "de"),
        }
        unique = list({f.name: f for f in chosen}.values())
        return {"op": "compare"}, _request_bytes(request), unique, {}

    def result(
        self,
        reply: Mapping[str, Any],
        attached: list[bytes],
        caller: Caller,
        session: str,
        data_class: str,
    ) -> dict[str, Any]:
        """The result of a run from a reply that passed check_reply; the new files go into
        the session."""
        status, code = reply["status"], reply["exit_code"]
        duration, names = reply["duration_ms"], reply["files"]
        notes = [shown_text(str(n).encode("utf-8", "replace"), 300) for n in reply["notes"][:20]]
        entries = []
        for filename, data in zip(names, attached[2:], strict=True):
            stored = self.store.put(caller.principal.sub, session, filename, data, data_class)
            if stored is None:
                why = (
                    "it is too large"
                    if len(data) > self.settings.max_file
                    else "the session is full, delete files that are no longer needed"
                )
                notes.append(f"file {ascii(filename)} was not kept: {why}")
                continue
            entries.append(stored.entry())
        return {
            "ok": status == "finished" and code == 0,
            "status": status,
            "exit_code": code,
            "duration_ms": duration,
            "stdout": shown_text(attached[0], STDOUT_MAX),
            "stderr": shown_text(attached[1], STDERR_MAX),
            "stdout_truncated": bool(reply.get("stdout_truncated"))
            or len(attached[0]) > STDOUT_MAX,
            "stderr_truncated": bool(reply.get("stderr_truncated"))
            or len(attached[1]) > STDERR_MAX,
            "files": entries,
            "notes": notes,
        }

    # -- health ------------------------------------------------------------

    def health(self) -> tuple[int, dict[str, Any]]:
        writable = self.audit.writable() and not self.audit.failed
        required = self.settings.revocations_dir is not None
        age = self.revocations.age()
        if not required:
            state = "off"
        elif age is None:
            state = "missing"
        else:
            state = "stale" if age > REVOCATION_MAX_AGE else "loaded"
        connected = self.pool.connected
        healthy = writable and state in ("off", "loaded") and connected > 0
        body: dict[str, Any] = {
            "status": "ok" if healthy else "unavailable",
            "audit": "ok" if writable else "unavailable",
            "revocations": state,
            "executors": connected,
        }
        if age is not None:
            body["revocations_age_seconds"] = int(age)
        return (200 if healthy else 503), body


def _request_bytes(request: Mapping[str, Any]) -> bytes:
    raw = json.dumps(request, ensure_ascii=False).encode("utf-8", "replace")
    if len(raw) > MAX_REQUEST:
        raise Unusable("too_large", "The request holds more content than one document takes.")
    return raw


def _correlation_id(headers: Mapping[str, str]) -> str:
    # The kit takes pairs; the header object of http.server is not a Mapping.
    return correlation_id_from_headers(list(headers.items()))


# ── HTTP ────────────────────────────────────────────────────────────────────


class TlsContext:
    """The server certificate of the platform PKI, read again when the files change."""

    def __init__(self, cert: Path, key: Path) -> None:
        self._cert, self._key = cert, key
        self._stamps = (_stamp(cert), _stamp(key))
        self._context = self._load()
        self._lock = threading.Lock()

    def _load(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(self._cert), keyfile=str(self._key))
        return context

    def current(self) -> ssl.SSLContext:
        with self._lock:
            stamps = (_stamp(self._cert), _stamp(self._key))
            if stamps != self._stamps:
                try:
                    self._context, self._stamps = self._load(), stamps
                except (OSError, ssl.SSLError) as error:
                    _log.warning("the new certificate is not usable: %s", type(error).__name__)
            return self._context


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, app: App, tls: TlsContext | None) -> None:
        settings = app.settings
        self.address_family = socket.AF_INET6 if ":" in settings.host else socket.AF_INET
        super().__init__((settings.host, settings.port), Handler)
        self.app = app
        self.tls = tls

    def get_request(self) -> tuple[Any, Any]:
        connection, address = super().get_request()
        connection.settimeout(30)
        if self.tls is not None:
            # The handshake runs in the request's thread, not in the accepting one.
            connection = self.tls.current().wrap_socket(
                connection, server_side=True, do_handshake_on_connect=False
            )
        return connection, address

    def handle_error(self, request: object, client_address: object) -> None:
        # The default prints a traceback, which could quote parts of a request.
        _log.info("connection ended: %s", sys.exc_info()[0].__name__)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Server
    # Bytes of the request body that were not read yet.
    _unread_body = 0

    def version_string(self) -> str:
        return SERVER_NAME

    def log_message(self, *args: object) -> None:
        pass

    def _send(self, status: int, body: Any, headers: Mapping[str, str] | None = None) -> None:
        # A lone surrogate the caller sent comes back as its JSON escape.
        text = "" if body is None else json.dumps(body, ensure_ascii=False)
        raw = text.encode("utf-8", "backslashreplace")
        sent = {"Content-Type": "application/json"} if body is not None else {}
        sent.update(headers or {})
        self._write(status, raw, sent)

    def _discard(self) -> None:
        """Read and drop a refused body before the answer: a client still sending would
        otherwise see a broken connection instead of the refusal. A body far above the
        limit is left and the connection ends."""
        left, self._unread_body = self._unread_body, 0
        if left > 4 * self.server.app.settings.max_file:
            return
        while left:
            part = self.rfile.read(min(left, 64 * 1024))
            if not part:
                return
            left -= len(part)

    def _write(self, status: int, raw: bytes, headers: dict[str, str]) -> None:
        self._discard()
        self.send_response(status)
        headers["Content-Length"] = str(len(raw))
        headers["Cache-Control"] = "no-store"
        headers["X-Content-Type-Options"] = "nosniff"
        if self.close_connection:
            headers["Connection"] = "close"
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _problem(self, status: int, envelope: Any) -> None:
        headers = dict(envelope.http_headers())
        if status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        self._send(status, envelope.to_dict(), headers)

    def _guarded(self, action: Callable[[], None]) -> None:
        """Run one request; every failure is answered with a problem document."""
        app = self.server.app
        try:
            action()
        except AuthzDenied as denied:
            self._problem(denied.status, denied.envelope)
        except Refused as refused:
            self._problem(refused.status, refused.envelope)
        except ToolError as error:
            envelope = app.envelope(
                error.code, self.headers, retry_after=error.retry_after, status=error.status
            )
            self._problem(envelope.status, envelope)
        except OSError:
            self.close_connection = True
            raise
        except Exception as error:  # noqa: BLE001 - never a traceback with request parts
            _log.error("request failed: %s", type(error).__name__)
            self.close_connection = True
            self._problem(500, app.envelope("PK-INTERNAL-001", self.headers))

    def _unread(self, status: int, code: str) -> None:
        """Refuse without reading the body, so the connection ends."""
        self.close_connection = True
        self._problem(status, self.server.app.envelope(code, self.headers, status=status))

    def _length(self, limit: int) -> int | None:
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or self.headers.get("Transfer-Encoding"):
            self._unread(400, "PK-INPUT-001")
            return None
        if int(length) > limit:
            self._unread_body = int(length)
            self._unread(422, "PK-INPUT-001")
            return None
        return int(length)

    def _session(self) -> str:
        session = self.headers.get(SESSION_HEADER, "")
        if not SESSION_ID.fullmatch(session):
            raise ToolError("PK-INPUT-001")
        return session

    # -- files -------------------------------------------------------------

    def _file_route(self) -> tuple[str | None, dict[str, list[str]]] | None:
        """(file id or None, query) of a path under /files; None for any other path."""
        parts = urlsplit(self.path)
        if parts.path == "/files":
            return None if parts.fragment else (None, parse_qs(parts.query, errors="strict"))
        head, _, file_id = parts.path.rpartition("/")
        if head == "/files" and FILE_ID.fullmatch(file_id):
            return file_id, {}
        return None

    def _files(self, operation: str, run: Callable[[Caller, str], None]) -> None:
        def action() -> None:
            app = self.server.app
            caller = app.admit(self.headers, operation, Effect.READ)
            wait = app.transfers.take(caller.principal.sub)
            if wait is not None:
                raise ToolError("PK-RATE-001", wait)
            run(caller, self._session())

        self._guarded(action)

    def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
        if self.path == "/health":
            self._send(*self.server.app.health())
            return
        route = self._file_route()
        if route is None:
            self._send(405 if self.path == "/mcp" else 404, None)
            return
        file_id = route[0]
        app = self.server.app

        def listing(caller: Caller, session: str) -> None:
            files = app.listing(caller, session)
            self._send(200, {"files": [f.entry() for f in files]})

        def one(caller: Caller, session: str) -> None:
            stored = app.download(caller, session, str(file_id))
            self._write(
                200,
                stored.data,
                {
                    "Content-Type": media_type(stored.name),
                    "Content-Disposition": f"attachment; filename*=UTF-8''{quote(stored.name)}",
                    DATA_CLASS_HEADER: stored.data_class,
                },
            )

        if file_id is None:
            self._files("list_files", listing)
        else:
            self._files("download_file", one)

    def do_DELETE(self) -> None:  # noqa: N802 - the name http.server calls
        route = self._file_route()
        if route is None or route[0] is None:
            self._send(404, None)
            return

        def remove(caller: Caller, session: str) -> None:
            self.server.app.remove(caller, session, str(route[0]))
            self._write(204, b"", {})

        self._files("delete_file", remove)

    def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
        route = self._file_route()
        if route is not None and route[0] is None:
            self._upload(route[1])
            return
        if self.path != "/mcp":
            self.close_connection = True
            self._send(404, None)
            return
        length = self._length(MAX_BODY)
        if length is None:
            return
        raw = self.rfile.read(length)
        kind = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if kind != "application/json":
            self._send(415, None)
            return

        def answer() -> None:
            app = self.server.app
            try:
                message = parse_json(raw)
            except ValueError:
                raise Refused(400, app.envelope("PK-INPUT-001", self.headers)) from None
            self._send(*app.handle(self.headers, message))

        self._guarded(answer)

    def _upload(self, query: dict[str, list[str]]) -> None:
        app = self.server.app
        length = self._length(app.settings.max_file)
        if length is None:
            return
        # Before the body is read: who asks, and whether there is room for another upload.
        caller: list[Caller] = []

        def admit() -> None:
            caller.append(app.admit(self.headers, "upload_file", Effect.READ))
            wait = app.transfers.take(caller[0].principal.sub)
            if wait is not None:
                raise ToolError("PK-RATE-001", wait)

        self.close_connection = True
        self._unread_body = length
        self._guarded(admit)
        if not caller:
            return
        if not app.uploads.acquire(blocking=False):
            self._unread(429, "PK-RATE-001")
            return
        try:
            data = self.rfile.read(length)
            self._unread_body = 0
            if len(data) != length:
                return
            self.close_connection = False

            def store() -> None:
                names = query.get("name", [])
                stated = self.headers.get(DATA_CLASS_HEADER, "").strip()
                data_class = stated or data_classes.highest().id
                if (
                    len(names) != 1
                    or not protocol.valid_name(names[0])
                    or data_class not in data_classes.ids()
                ):
                    raise ToolError("PK-INPUT-001")
                stored = app.upload(caller[0], self._session(), names[0], data, data_class)
                self._send(201, stored.entry())

            self._guarded(store)
        finally:
            app.uploads.release()


def serve(settings: Settings) -> int:
    app = App(settings)
    app.start()
    tls = None
    if settings.tls_cert is not None and settings.tls_key is not None:
        tls = TlsContext(settings.tls_cert, settings.tls_key)
    server = Server(app, tls)
    stop = threading.Event()
    delivery = threading.Thread(target=app.audit.writer.run, args=(stop,), daemon=True)
    delivery.start()

    def expire() -> None:
        while not stop.wait(60):
            app.store.expire()

    threading.Thread(target=expire, daemon=True).start()

    def shut_down(*_: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shut_down)
    signal.signal(signal.SIGINT, shut_down)
    _log.info("listening on %s:%d (%s)", settings.host, settings.port, "TLS" if tls else "HTTP")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        stop.set()
        delivery.join(timeout=5)
    return 0


def health(settings: Settings) -> int:
    """The container's health check: asks the running server on loopback."""
    name = "::1" if settings.host == "::" else "127.0.0.1"
    try:
        connection = socket.create_connection((name, settings.port), timeout=3)
        with connection:
            stream: socket.socket = connection
            if settings.tls_cert is not None:
                context = ssl.create_default_context(
                    cafile=str(settings.tls_ca) if settings.tls_ca else None
                )
                stream = context.wrap_socket(connection, server_hostname=AUDIENCE)
            stream.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            status = stream.recv(32)
    except OSError as error:
        print(f"unhealthy: {type(error).__name__}")
        return 1
    healthy = status.startswith(b"HTTP/1.1 200")
    print("healthy" if healthy else "unhealthy")
    return 0 if healthy else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gateway", description=__doc__.split("\n", 1)[0])
    parser.add_argument("command", nargs="?", choices=("serve", "health"), default="serve")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s"
    )
    try:
        settings = Settings.from_env(os.environ)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return health(settings) if args.command == "health" else serve(settings)


if __name__ == "__main__":
    raise SystemExit(main())

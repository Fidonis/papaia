"""papaia-extract: the text of a document or picture for the workplace (ADR 0050).

The workplace's backend is the one caller; it never parses a foreign file itself. This
service takes the bytes, holds them to the limits, has Apache Tika parse them on the same
internal network and answers with the text. It writes nothing to disk, keeps nothing after
the answer and logs neither names nor content.

    POST /v1/extract    the file as the request body, Content-Length required
    GET  /v1/limits     the limits in force
    GET  /healthz       200 while Tika answers, else 503

Tika alone cannot hold the limits: it cuts a PDF at its page limit and answers 200, it
answers 200 for an encrypted, damaged or timed-out file, and its limit of the request size
is one for all callers, the ingester of the RAG system among them. So every file is looked
at first, with OCR off (type, pages, size of a picture), and only then extracted, and every
way Tika reports a failure is turned into a status and a code of its own.

docs/extraction.md is the contract. Standard library only.
"""

from __future__ import annotations

import argparse
import codecs
import html.parser
import http.client
import http.server
import io
import json
import os
import re
import signal
import struct
import sys
import threading
import time
import urllib.parse
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass

MIB = 1024 * 1024

MAX_PIXELS = 60_000_000  # of one picture, or of one page of a TIFF
MAX_CHARS = 2_000_000  # of the text of one answer; the rest is cut and said so
MAX_EXPANDED_BYTES = 200 * MIB  # of the members of a zip container (OOXML, ODF)
MAX_MEMBERS = 10_000
MAX_ENGINE_BYTES = 32 * MIB  # of one answer of Tika
TIMEOUT_SECONDS = 180  # for one file; the preset `workplace` ends a parse before that
BODY_SECONDS = 60  # to receive the file
READ_SECONDS = 30  # to wait for the next bytes of the caller
WORKERS = 2  # files in work at once, the parser processes of Tika
MAX_CONNECTIONS = 32
PIECE_BYTES = MIB  # of a text file, decoded at a time
BUSY_RETRY_SECONDS = 5
UNAVAILABLE_RETRY_SECONDS = 10

# The presets of the engine (src/ai/rag/tika-config.json): a look without OCR and embedded
# files, and the extraction with German and English OCR.
PROBE, EXTRACT = "workplace-probe", "workplace"

PDF = "application/pdf"
HTML = frozenset({"text/html", "application/xhtml+xml"})
PICTURES = frozenset({"image/png", "image/jpeg", "image/tiff", "image/bmp", "image/gif"})
_OOXML = "application/vnd.openxmlformats-officedocument"
_ODF = "application/vnd.oasis.opendocument"
OFFICE = frozenset({
    f"{_OOXML}.wordprocessingml.document",
    f"{_OOXML}.wordprocessingml.template",
    f"{_OOXML}.spreadsheetml.sheet",
    f"{_OOXML}.spreadsheetml.template",
    f"{_OOXML}.presentationml.presentation",
    f"{_OOXML}.presentationml.slideshow",
    f"{_OOXML}.presentationml.template",
    "application/vnd.ms-word.document.macroenabled.12",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    f"{_ODF}.text",
    f"{_ODF}.spreadsheet",
    f"{_ODF}.presentation",
    "application/rtf",
})
# Text in another encoding than UTF-8 is taken when the engine says it is one of these.
TEXT_LIKE = frozenset({"application/json", "application/xml"})
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]")
_NUL = re.compile("\x00")
# The markers of JPEG that start a frame header, which holds the size of the picture.
_JPEG_FRAMES = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


class Refusal(Exception):
    """An answer other than the text: its status, code and message."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        limit: int | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.limit = limit
        self.retry_after = retry_after


def _busy() -> Refusal:
    return Refusal(429, "busy", "too many files are in work; try again shortly",
                   retry_after=BUSY_RETRY_SECONDS)


def _unavailable() -> Refusal:
    return Refusal(503, "unavailable", "the text extraction is not available",
                   retry_after=UNAVAILABLE_RETRY_SECONDS)


def _timeout() -> Refusal:
    return Refusal(504, "timeout", f"the file was not read within {TIMEOUT_SECONDS} seconds",
                   limit=TIMEOUT_SECONDS)


def _unreadable() -> Refusal:
    return Refusal(422, "unreadable", "the file is damaged or cannot be read")


def _engine_failed() -> Refusal:
    return Refusal(502, "engine_failed", "the text extraction failed")


def _too_large_content() -> Refusal:
    return Refusal(413, "content_too_large", "the file holds more content than is taken")


@dataclass(frozen=True)
class Limits:
    """The limits an operator may set; the others are fixed."""

    max_bytes: int = 20 * MIB
    max_pages: int = 500
    max_ocr_pages: int = 50

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Limits:
        def number(name: str, default: int, highest: int) -> int:
            raw = env.get(name, "").strip()
            if not raw:
                return default
            if not (raw.isascii() and raw.isdigit() and 1 <= int(raw) <= highest):
                raise ValueError(f"{name} must be a whole number from 1 to {highest}, not {raw!r}")
            return int(raw)

        default = cls()
        return cls(
            number("EXTRACT_MAX_BYTES", default.max_bytes, 100 * MIB),
            # The presets of the engine stop reading a PDF after 1000 pages.
            number("EXTRACT_MAX_PAGES", default.max_pages, 1000),
            number("EXTRACT_MAX_OCR_PAGES", default.max_ocr_pages, 200),
        )

    def public(self) -> dict[str, int]:
        return {
            "max_bytes": self.max_bytes,
            "max_pages": self.max_pages,
            "max_ocr_pages": self.max_ocr_pages,
            "max_pixels": MAX_PIXELS,
            "max_characters": MAX_CHARS,
            "timeout_seconds": TIMEOUT_SECONDS,
        }


# ── the engine ───────────────────────────────────────────────────────────────


def engine_refusal(status: int, body: bytes) -> Refusal:
    """What a status of Tika other than 200 means for the file. The state in the body says
    why a parser process gave up."""
    try:
        state = json.loads(body).get("status")
    except (ValueError, AttributeError, RecursionError):
        state = None
    if status == 429:
        return _busy()
    if status == 413:  # more text than Tika passes on, or a limit of the engine
        return _too_large_content()
    if state in ("TIMEOUT", "PARTIAL_TIMEOUT"):
        return _timeout()
    # The parser process died of this file.
    if state in ("OOM", "UNSPECIFIED_CRASH"):
        return _unreadable()
    if status == 503:
        return _unavailable()
    return _engine_failed()


class Engine:
    """The Tika server, reached over plain HTTP on the internal network."""

    def __init__(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError(f"the engine URL must be http://host:port, not {url!r}")
        self.host = parts.hostname
        self.port = parts.port or 9998

    def parse(self, preset: str, handler: str, data: bytes, deadline: float) -> dict:
        """The metadata of `data`, its text under `tk:content`, parsed with `preset`."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _timeout()
        connection = http.client.HTTPConnection(self.host, self.port, timeout=remaining)
        try:
            connection.request(
                "PUT",
                f"/tika/preset/{preset}/json/{handler}",
                body=data,
                headers={"Accept": "application/json",
                         "Content-Type": "application/octet-stream"},
            )
            response = connection.getresponse()
            body = response.read(MAX_ENGINE_BYTES + 1)
        except TimeoutError:
            raise _timeout() from None
        except (OSError, http.client.HTTPException):
            raise _unavailable() from None
        finally:
            connection.close()
        if response.status != 200:
            raise engine_refusal(response.status, body)
        if len(body) > MAX_ENGINE_BYTES:
            raise _too_large_content()
        try:
            metadata = json.loads(body)
        except (ValueError, RecursionError):
            raise _engine_failed() from None
        if not isinstance(metadata, dict):
            raise _engine_failed()
        return metadata

    def healthy(self) -> bool:
        connection = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            connection.request("GET", "/tika")
            return connection.getresponse().status == 200
        except (OSError, http.client.HTTPException):
            return False
        finally:
            connection.close()


# ── the pages of a PDF ───────────────────────────────────────────────────────


class _Body(html.parser.HTMLParser):
    """The text in the body of Tika's XHTML of a PDF, and where its pages lie in it: the engine
    puts one `<div class="page">` per page into the body, also for an empty one. What follows
    the last of them (outline, form values, attached files) is on no page. A file attached to
    the document comes after its pages, behind a `<div class="embedded">`, and an attached PDF
    brings pages of its own there."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.starts: list[int] = []
        self.end = 0  # of the last page
        self.seen = False
        self._attached = False  # an attached file has begun
        self._length = 0
        self._depth: int | None = None  # of the open elements below the body
        self._page = False  # inside a page

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._depth is None:
            if tag == "body":
                self._depth, self.seen = 0, True
            return
        if self._depth == 0 and tag == "div":
            if ("class", "embedded") in attrs:
                self._attached = True
            elif ("class", "page") in attrs and not self._attached:
                self.starts.append(self._length)
                self._page = True
        self._depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "body":
            self._depth = None
        elif self._depth:
            self._depth -= 1
            if self._depth == 0 and self._page:
                self.end, self._page = self._length, False

    def handle_data(self, data: str) -> None:
        if self._depth is not None:
            self.parts.append(data)
            self._length += len(data)


def pdf_text(content: str) -> tuple[str, list[int]]:
    """The text of a PDF without markup, and the offsets of its pages in it: where each one
    starts and, last, where the last one ends."""
    body = _Body()
    body.feed(content)
    body.close()
    if not body.seen:
        return content.strip(), []
    whole = "".join(body.parts)
    text = whole.strip()
    # What the strip took at the start moves every page.
    lead = len(whole) - len(whole.lstrip())
    offsets = [*body.starts, body.end] if body.starts else []
    return text, [min(max(offset - lead, 0), len(text)) for offset in offsets]


# ── one file ─────────────────────────────────────────────────────────────────


def _first(value: object) -> object:
    """Tika writes a metadata key with several values as a list."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _number(metadata: dict, key: str) -> int | None:
    raw = str(_first(metadata.get(key)) or "")
    return int(raw) if raw.isascii() and raw.isdigit() else None


def parse_failure(metadata: dict) -> Refusal | None:
    """Tika answers 200 for a file it could not read and names the reason in the metadata."""
    trace = str(_first(metadata.get("tk:exception:container-exception")) or "")
    if not trace:
        return None
    if "EncryptedDocumentException" in trace:
        return Refusal(422, "encrypted", "the file is protected by a password")
    if "TikaTimeoutException" in trace:
        return _timeout()
    return _unreadable()


def check_archive(data: bytes) -> None:
    """A zip container (OOXML, ODF) that would unpack to more than is taken is refused
    before anything unpacks it."""
    if not data.startswith(b"PK\x03\x04"):
        return
    # zipfile builds an object for every entry of the directory as it opens the file, far
    # larger than the entry: count the signature each entry starts with beforehand.
    if data.count(b"PK\x01\x02") > MAX_MEMBERS:
        raise _too_large_content()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
        raise _unreadable() from None
    if sum(m.file_size for m in members) > MAX_EXPANDED_BYTES:
        raise _too_large_content()


def tiff_pages(data: bytes, most: int) -> list[tuple[int, int]]:
    """(width, height) of the pages of a TIFF, at most one more than `most`. Tika reads
    every page by OCR but reports no number of pages."""
    order = {b"II": "<", b"MM": ">"}.get(data[:2])
    pages: list[tuple[int, int]] = []
    seen: set[int] = set()
    try:
        if order is None or struct.unpack_from(order + "H", data, 2)[0] != 42:
            raise _unreadable()
        offset = struct.unpack_from(order + "I", data, 4)[0]
        while offset and len(pages) <= most:
            if offset in seen:
                raise _unreadable()
            seen.add(offset)
            count = struct.unpack_from(order + "H", data, offset)[0]
            size: dict[int, int] = {}
            for index in range(count):
                entry = offset + 2 + 12 * index
                tag, kind = struct.unpack_from(order + "HH", data, entry)
                if tag in (256, 257) and kind in (3, 4):  # width, height; short or long
                    code = "H" if kind == 3 else "I"
                    size[tag] = struct.unpack_from(order + code, data, entry + 8)[0]
            if len(size) != 2:
                raise _unreadable()
            pages.append((size[256], size[257]))
            offset = struct.unpack_from(order + "I", data, offset + 2 + 12 * count)[0]
    except struct.error:
        raise _unreadable() from None
    if not pages:
        raise _unreadable()
    return pages


def jpeg_size(data: bytes) -> tuple[int, int]:
    """(width, height) from the frame header of a JPEG. Tika's `tiff:ImageWidth` is not
    taken for one: it is whatever the EXIF data of the file claims."""
    offset = 2
    while True:
        offset = data.find(b"\xff", offset)
        if offset < 0:
            raise _unreadable()
        while offset < len(data) and data[offset] == 0xFF:  # fill bytes
            offset += 1
        if offset >= len(data):
            raise _unreadable()
        marker = data[offset]
        offset += 1
        if marker <= 0x01 or 0xD0 <= marker <= 0xD8:
            continue  # no segment behind it
        if marker in (0xD9, 0xDA):  # the end, or image data before any frame header
            raise _unreadable()
        try:
            if marker in _JPEG_FRAMES:
                height, width = struct.unpack_from(">HH", data, offset + 3)
                if not width or not height:
                    raise _unreadable()
                return width, height
            offset += struct.unpack_from(">H", data, offset)[0]
        except struct.error:
            raise _unreadable() from None


def _start_of(data: bytes, encoding: str, errors: str, refused: re.Pattern[str]) -> str | None:
    """The start of `data` decoded, as much as an answer holds and enough beyond to see
    that it was cut; None when a character of `refused` is anywhere in it. Piece by piece:
    as one string a large file takes up to four times its size."""
    decoder = codecs.getincrementaldecoder(encoding)(errors)
    parts: list[str] = []
    wanted = MAX_CHARS + 2  # a byte order mark and one character more than the answer
    for start in range(0, len(data), PIECE_BYTES):
        end = start + PIECE_BYTES
        part = decoder.decode(data[start:end], end >= len(data))
        if refused.search(part):
            return None
        if wanted:
            parts.append(part[:wanted])
            wanted -= len(parts[-1])
    return "".join(parts)


def plain_text(data: bytes, content_type: str) -> str | None:
    """`data` as text: UTF-8 without control characters, or, when the engine calls it
    text, in the encoding it names. None for anything else."""
    try:
        text = _start_of(data, "utf-8-sig", "strict", _CONTROL)
    except UnicodeDecodeError:
        text = None
    if text is not None:
        return text
    media, _, parameters = content_type.partition(";")
    media = media.strip().lower()
    if not (media.startswith("text/") or media in TEXT_LIKE):
        return None
    found = re.search(r"charset=\s*\"?([A-Za-z0-9._-]+)", parameters)
    try:
        encoding = codecs.lookup(found.group(1) if found else "cp1252").name
        b"a".decode(encoding, errors="replace")  # LookupError unless it encodes text
        text = _start_of(data, encoding, "replace", _NUL)
    except (LookupError, UnicodeError):
        return None
    return None if text is None else text.removeprefix("\ufeff")


def _answer(media: str, text: str, *, form: str, pages: int | None, ocr_pages: int,
            cut: bool = False, page_offsets: list[int] | None = None) -> dict:
    return {
        "media_type": media,
        "format": form,
        "text": text[:MAX_CHARS],
        "pages": pages,
        "page_offsets": page_offsets and [min(offset, MAX_CHARS) for offset in page_offsets],
        "ocr_pages": ocr_pages,
        "truncated": cut or len(text) > MAX_CHARS,
    }


def _check_pdf(metadata: dict, limits: Limits) -> int:
    pages = _number(metadata, "xmpTPg:NPages")
    if pages is None:
        raise _unreadable()
    if pages > limits.max_pages:
        raise Refusal(413, "too_many_pages",
                      f"the file has {pages} pages, at most {limits.max_pages} are taken",
                      limit=limits.max_pages)
    # The pages Tika reads by OCR, which it counts with OCR off too: those without a text
    # layer and those whose characters have no Unicode meaning. Each costs seconds,
    # so their number has a limit of its own. Without the count every page is taken for one.
    scanned = _number(metadata, "pdf:ocr-page-count")
    _check_ocr_pages(pages if scanned is None else scanned, limits)
    return pages


def _check_ocr_pages(scanned: int, limits: Limits) -> None:
    if scanned > limits.max_ocr_pages:
        raise Refusal(413, "too_many_scanned_pages",
                      f"the file has more than {limits.max_ocr_pages} pages that have to be"
                      " read by OCR", limit=limits.max_ocr_pages)


def _check_picture(media: str, metadata: dict, data: bytes, limits: Limits) -> int:
    """The number of pages of the picture that OCR reads."""
    if media == "image/tiff":
        sizes = tiff_pages(data, limits.max_ocr_pages)
    elif media == "image/jpeg":
        sizes = [jpeg_size(data)]
    else:
        width = _number(metadata, "tiff:ImageWidth")
        height = _number(metadata, "tiff:ImageLength")
        if width is None or height is None:
            raise _unreadable()
        sizes = [(width, height)]
    _check_ocr_pages(len(sizes), limits)
    if any(width * height > MAX_PIXELS for width, height in sizes):
        raise Refusal(413, "image_too_large",
                      f"the picture has more than {MAX_PIXELS} pixels", limit=MAX_PIXELS)
    return len(sizes)


def extract(engine: Engine, limits: Limits, data: bytes, deadline: float) -> dict:
    """The answer for one file within `limits`, or Refusal."""
    check_archive(data)
    # The metadata alone: the text of the look is never used.
    probe = engine.parse(PROBE, "ignore", data, deadline)
    content_type = str(_first(probe.get("Content-Type")) or "")
    media = content_type.split(";", 1)[0].strip().lower()
    failure = parse_failure(probe)
    if failure is not None and failure.code == "encrypted":
        # A protected office file is detected as a container of its own type.
        raise failure
    if media not in OFFICE | HTML | PICTURES | {PDF}:
        text = plain_text(data, content_type)
        if text is None:
            raise Refusal(415, "unsupported_type", "this type of file is not taken")
        kept = media.startswith("text/") or media in TEXT_LIKE
        return _answer(media if kept else "text/plain", text, form="plain", pages=None,
                       ocr_pages=0)
    if failure is not None:
        raise failure

    pages: int | None = None
    pictures = 0
    if media == PDF:
        pages = _check_pdf(probe, limits)
    elif media in PICTURES:
        pictures = _check_picture(media, probe, data, limits)
        pages = pictures if media == "image/tiff" else None

    # Markdown keeps the tables of office files; elsewhere it would only escape the text.
    form = "markdown" if media in OFFICE else "plain"
    # XHTML for a PDF: its body holds the text of the plain handler, divided into pages.
    handler = "xml" if media == PDF else "md" if form == "markdown" else "text"
    metadata = engine.parse(EXTRACT, handler, data, deadline)
    failure = parse_failure(metadata)
    if failure is not None:
        raise failure
    content = str(_first(metadata.get("tk:content")) or "")
    page_offsets = None
    if media == PDF:
        text, offsets = pdf_text(content)
        # Only where every page is accounted for does a position say which page it is on.
        page_offsets = offsets if len(offsets) == pages + 1 else None
    else:
        text = content.strip()
    cut = "tk:rendering:failed-page" in metadata or any(
        key.endswith("limit-reached") for key in metadata)
    ocr_pages = (_number(metadata, "pdf:ocr-page-count") or 0) if media == PDF else pictures
    return _answer(media, text, form=form, pages=pages, ocr_pages=ocr_pages, cut=cut,
                   page_offsets=page_offsets)


# ── HTTP ─────────────────────────────────────────────────────────────────────


def _log(message: str) -> None:
    print(f"papaia-extract: {message}", file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = READ_SECONDS
    server_version = "papaia-extract"
    sys_version = ""
    server: Server

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # one line per file below, without the request line of the caller

    @property
    def _path(self) -> str:
        return urllib.parse.urlsplit(self.path).path

    def _send(self, status: int, document: dict, retry_after: int | None = None) -> None:
        body = json.dumps(document, ensure_ascii=False).encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, refusal: Refusal) -> None:
        error: dict[str, object] = {"code": refusal.code, "message": refusal.message}
        if refusal.limit is not None:
            error["limit"] = refusal.limit
        self._send(refusal.status, {"error": error}, refusal.retry_after)

    def do_GET(self) -> None:
        if self._path == "/healthz":
            if self.server.engine.healthy():
                self._send(200, {"status": "ok"})
            else:
                self._refuse(_unavailable())
        elif self._path == "/v1/limits":
            self._send(200, self.server.limits.public())
        elif self._path == "/v1/extract":
            self._refuse(Refusal(405, "method_not_allowed", "send the file with POST"))
        else:
            self._refuse(Refusal(404, "not_found", "no such address"))

    def _length(self) -> int:
        if self.headers.get("Transfer-Encoding") is not None:
            raise Refusal(411, "length_required", "send the file with Content-Length")
        raw = self.headers.get("Content-Length")
        if raw is None:
            raise Refusal(411, "length_required", "send the file with Content-Length")
        raw = raw.strip()
        if not (raw.isascii() and raw.isdigit()) or int(raw) == 0:
            raise Refusal(400, "bad_request", "the request holds no file")
        return int(raw)

    def _read(self, length: int, keep: bool) -> bytes:
        """`length` bytes of the body, within BODY_SECONDS; without `keep` they are thrown
        away, so that the caller reads the answer instead of a broken connection."""
        deadline = time.monotonic() + BODY_SECONDS
        parts: list[bytes] = []
        remaining = length
        while remaining:
            if time.monotonic() > deadline:
                raise TimeoutError
            part = self.rfile.read1(min(remaining, 1 << 18))
            if not part:
                raise ConnectionError
            remaining -= len(part)
            if keep:
                parts.append(part)
        return b"".join(parts)

    def do_POST(self) -> None:
        started = time.monotonic()
        size = 0
        status, note = 200, "ok"
        try:
            if self._path != "/v1/extract":
                raise Refusal(404, "not_found", "no such address")
            size = self._length()
            limits = self.server.limits
            if size > limits.max_bytes:
                self._read(min(size, 2 * limits.max_bytes), keep=False)
                raise Refusal(413, "file_too_large",
                              f"the file holds more than {limits.max_bytes} bytes",
                              limit=limits.max_bytes)
            if not self.server.slots.acquire(blocking=False):
                self._read(size, keep=False)
                raise _busy()
            try:
                data = self._read(size, keep=True)
                result = extract(self.server.engine, limits, data,
                                 time.monotonic() + TIMEOUT_SECONDS)
            finally:
                self.server.slots.release()
            note = (f"ok type={result['media_type']} pages={result['pages']}"
                    f" ocr_pages={result['ocr_pages']}")
            self._send(200, result)
        except Refusal as refusal:
            status, note = refusal.status, refusal.code
            self._refuse(refusal)
        except OSError:  # the caller went away or stopped sending
            status, note = 0, "connection"
            self.close_connection = True
        except Exception as exc:  # noqa: BLE001 - the answer must not depend on the file
            status, note = 500, f"internal {type(exc).__name__}"
            self._refuse(Refusal(500, "internal", "the text extraction failed"))
        _log(f"status={status} {note} bytes={size}"
             f" ms={int(1000 * (time.monotonic() - started))}")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], engine: Engine, limits: Limits) -> None:
        self.engine = engine
        self.limits = limits
        self.slots = threading.BoundedSemaphore(WORKERS)
        self._connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, Handler)

    def process_request(self, request, client_address) -> None:  # type: ignore[no-untyped-def]
        if not self._connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connections.release()
            raise

    def process_request_thread(self, request, client_address) -> None:  # type: ignore[no-untyped-def]
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()

    def handle_error(self, request, client_address) -> None:  # type: ignore[no-untyped-def]
        _log(f"connection failed: {type(sys.exc_info()[1]).__name__}")


def health(port: int) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        connection.request("GET", "/healthz")
        return 0 if connection.getresponse().status == 200 else 1
    except (OSError, http.client.HTTPException):
        return 1
    finally:
        connection.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="extract", description="papaia-extract")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="serve the extraction")
    run.add_argument("--engine", required=True, help="URL of the Tika server")
    run.add_argument("--listen", default="0.0.0.0:8000", help="address:port")
    check = commands.add_parser("health", help="exit 0 while the service and Tika answer")
    check.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    if args.command == "health":
        return health(args.port)
    try:
        host, _, port = args.listen.rpartition(":")
        server = Server((host, int(port)), Engine(args.engine), Limits.from_env(os.environ))
    except (OSError, ValueError) as exc:
        _log(str(exc))
        return 2
    # Python as the first process of a container ignores SIGTERM unless it is handled.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    _log(f"listening on {args.listen}")
    with server:
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""papaia-extract: the text of a document or picture for the workplace (ADR 0050).

The service (`src/infra/extract/extract.py`) is one standard-library file in the core's own
image `ghcr.io/fidonis/papaia-extract`, so it is imported here straight from the checkout.
Apache Tika is a stand-in that answers with metadata of the shape the pinned server writes;
the service itself runs over real sockets on the loopback interface.
"""

from __future__ import annotations

import http.client
import http.server
import io
import json
import struct
import sys
import threading
import types
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MODULE_DIR = REPO / "src" / "infra" / "extract"

PDF = "application/pdf"
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _service_module():
    path = MODULE_DIR / "extract.py"
    module = types.ModuleType("papaia_extract_service")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


ex = _service_module()


class FakeTika:
    """Answers each preset with the metadata (or status) the test names."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []  # (preset, handler)
        self.probe: dict | tuple[int, bytes] = {"Content-Type": PDF}
        self.full: dict | tuple[int, bytes] = {"Content-Type": PDF, "tk:content": "text"}
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _answer(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._answer(200, b"This is Tika Server.")

            def do_PUT(self) -> None:
                self.rfile.read(int(self.headers["Content-Length"]))
                _, _, _, preset, _, handler = self.path.split("/")
                fake.calls.append((preset, handler))
                answer = fake.probe if preset == ex.PROBE else fake.full
                if isinstance(answer, tuple):
                    self._answer(*answer)
                else:
                    self._answer(200, json.dumps(answer).encode("utf-8"))

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Service:
    def __init__(self, engine_url: str, limits: object) -> None:
        self.server = ex.Server(("127.0.0.1", 0), ex.Engine(engine_url), limits)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None) -> tuple[int, dict, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.putrequest(method, path)
            headers = dict(headers or {})
            if body is not None:
                headers.setdefault("Content-Length", str(len(body)))
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            if body:
                connection.send(body)
            response = connection.getresponse()
            return response.status, json.loads(response.read()), dict(response.getheaders())
        finally:
            connection.close()

    def post(self, body: bytes = b"file", **headers: str) -> tuple[int, dict, dict]:
        return self.request("POST", "/v1/extract", body, headers)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def tika():
    fake = FakeTika()
    yield fake
    fake.close()


@pytest.fixture
def service(tika):
    running = Service(tika.url, ex.Limits(max_bytes=4096, max_pages=10, max_ocr_pages=3))
    yield running
    running.close()


def code(answer: tuple[int, dict, dict]) -> tuple[int, str]:
    return answer[0], answer[1]["error"]["code"]


def pdf_pages(total: int, ocr: int = 0) -> dict:
    """The metadata of a PDF of `total` pages of which Tika reads `ocr` by OCR."""
    return {"Content-Type": PDF, "xmpTPg:NPages": str(total), "pdf:ocr-page-count": str(ocr)}


def tiff(sizes: list[tuple[int, int]], order: str = "<") -> bytes:
    """A TIFF of the page sizes `sizes`, directories only."""
    data = bytearray((b"II" if order == "<" else b"MM") + struct.pack(order + "HI", 42, 8))
    for index, (width, height) in enumerate(sizes):
        entries = struct.pack(order + "HHIHH", 256, 3, 1, width, 0)
        entries += struct.pack(order + "HHII", 257, 4, 1, height)
        following = len(data) + 2 + len(entries) + 4 if index + 1 < len(sizes) else 0
        data += struct.pack(order + "H", 2) + entries + struct.pack(order + "I", following)
    return bytes(data)


def segment(marker: int, content: bytes) -> bytes:
    return bytes((0xFF, marker)) + struct.pack(">H", len(content) + 2) + content


def frame(width: int, height: int, marker: int = 0xC0) -> bytes:
    return segment(marker, struct.pack(">BHHB", 8, height, width, 1) + b"\x01\x11\x00")


def jpeg(width: int, height: int) -> bytes:
    """A JPEG of that size, headers only."""
    return b"\xff\xd8" + frame(width, height) + segment(0xDA, b"\x00") + b"\xff\xd9"


def archive(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as handle:
        for name, content in members.items():
            handle.writestr(name, content)
    return buffer.getvalue()


# ── the text of a file ───────────────────────────────────────────────────────


def xhtml(*pages: str, title: str = "", after: str = "") -> str:
    """The XHTML of Tika for a PDF with these pages, and what it puts after the last one."""
    body = "".join(f'<div class="page">{page}</div>\n' for page in pages) + after
    return ('<html xmlns="http://www.w3.org/1999/xhtml">\n<head>\n'
            f'<meta name="dc:title" content="{title}" />\n<title>{title}</title>\n</head>\n'
            f"<body>{body}</body></html>")


def test_a_pdf_is_looked_at_and_then_read_with_ocr(service, tika):
    tika.probe = pdf_pages(2, ocr=1)
    tika.full = {"Content-Type": PDF, "dc:title": "(anonymous)", "pdf:ocr-page-count": "1",
                 "tk:content": xhtml('<div class="ocr" />\n<p>Jahresbericht\n</p>\n',
                                     "<p>Änderungen an der Schließanlage &amp; mehr\n</p>\n",
                                     title="(anonymous)")}

    status, body, headers = service.post(b"%PDF")

    assert status == 200
    assert body == {
        "media_type": PDF,
        "format": "plain",
        "text": "Jahresbericht\n\n\nÄnderungen an der Schließanlage & mehr",
        "pages": 2,
        "page_offsets": [0, 16, 54],
        "ocr_pages": 1,
        "truncated": False,
    }
    assert headers["Cache-Control"] == "no-store"
    assert tika.calls == [("workplace-probe", "ignore"), ("workplace", "xml")]


def test_page_offsets_enclose_each_page_of_a_pdf(service, tika):
    tika.probe = pdf_pages(3, ocr=1)
    # As Tika writes an outline, an attached file and the values of a form.
    after = ('<ul>\t<li>Gliederung</li>\n</ul>\n'
             '<div source="attachment" class="embedded" id="a.txt" />\n<p>Anhang</p>\n\n'
             '<div class="acroform"><ol>\t<li>Feld: Wert</li>\n</ol>\n</div>\n')
    tika.full = {"Content-Type": PDF, "tk:content": xhtml(
        "<p>Eins\n</p>\n", '<div class="ocr" />\n\n<p />\n', "<div><p>Drei</p></div>\n",
        after=after)}

    _, body, _ = service.post(b"%PDF")

    text, offsets = body["text"], body["page_offsets"]
    assert len(offsets) == 4 and offsets == sorted(offsets) and offsets[0] == 0
    assert [text[a:b].strip() for a, b in zip(offsets, offsets[1:], strict=False)] == [
        "Eins", "", "Drei"]
    rest = text[offsets[-1]:]
    assert "Gliederung" in rest and "Anhang" in rest and "Feld: Wert" in rest


def test_the_pages_of_an_attached_pdf_are_no_pages_of_the_document(service, tika):
    tika.probe = pdf_pages(2)
    # As Tika writes a PDF with a PDF attached to it: the pages of the attachment are
    # divided like those of the document and stand beside them.
    after = ('<div source="attachment" class="embedded" id="b.pdf" />\n'
             '<div class="page"><p>Anhang eins</p></div>\n\n'
             '<div class="page"><p>Anhang zwei</p></div>\n')
    tika.full = {"Content-Type": PDF, "tk:content": xhtml(
        "<p>Eins\n</p>\n", "<p>Zwei\n</p>\n", after=after)}

    _, body, _ = service.post(b"%PDF")

    text, offsets = body["text"], body["page_offsets"]
    assert [text[a:b].strip() for a, b in zip(offsets, offsets[1:], strict=False)] == [
        "Eins", "Zwei"]
    assert "Anhang zwei" in text[offsets[-1]:]


@pytest.mark.parametrize("content", [
    xhtml("<p>Eins</p>"),  # one page marked, the file has two
    "Eins\nZwei",  # no XHTML at all
])
def test_pages_the_engine_does_not_mark_give_no_page_offsets(service, tika, content):
    tika.probe = pdf_pages(2)
    tika.full = {"Content-Type": PDF, "tk:content": content}

    status, body, _ = service.post(b"%PDF")

    assert (status, body["page_offsets"]) == (200, None)
    assert body["text"].startswith("Eins") and "<" not in body["text"]


def test_page_offsets_stay_within_a_cut_text(service, tika, monkeypatch):
    monkeypatch.setattr(ex, "MAX_CHARS", 6)
    tika.probe = pdf_pages(2)
    tika.full = {"Content-Type": PDF, "tk:content": xhtml("<p>abcdefgh</p>", "<p>ij</p>")}

    _, body, _ = service.post(b"%PDF")

    assert (body["text"], body["page_offsets"], body["truncated"]) == ("abcdef", [0, 6, 6], True)


def test_an_office_file_is_answered_as_markdown(service, tika):
    tika.probe = {"Content-Type": DOCX}
    tika.full = {"Content-Type": DOCX, "tk:content": "# Titel\n\n|a|b|\n"}

    status, body, _ = service.post()

    assert (status, body["format"], body["text"]) == (200, "markdown", "# Titel\n\n|a|b|")
    assert body["pages"] is None and body["ocr_pages"] == 0
    assert body["page_offsets"] is None
    assert tika.calls[-1] == ("workplace", "md")


def test_a_picture_is_read_by_ocr(service, tika):
    tika.probe = {"Content-Type": "image/jpeg", "tiff:ImageWidth": "1600",
                  "tiff:ImageLength": "1200"}
    tika.full = {"Content-Type": "image/jpeg", "tk:content": "Öffnungszeiten"}

    status, body, _ = service.post(jpeg(1600, 1200))

    assert (status, body["text"], body["pages"], body["ocr_pages"]) == (
        200, "Öffnungszeiten", None, 1)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # What the EXIF data of the file claims does not count, too small or too large.
        (jpeg(9000, 9000), 413),
        (jpeg(800, 600), 200),
        # The frame header of a thumbnail lies inside its segment and is passed over.
        (b"\xff\xd8" + segment(0xE1, jpeg(10, 10)) + frame(9000, 9000), 413),
        # Fill bytes and stray bytes between two segments, a progressive frame.
        (b"\xff\xd8" + segment(0xE0, b"JFIF") + b"xx\xff\xff" + frame(9000, 9000, 0xC2)[1:], 413),
        # A table is no frame header, although its marker lies among them.
        (b"\xff\xd8" + segment(0xC4, b"\x00" * 8) + frame(800, 600), 200),
        (b"\xff\xd8" + segment(0xE0, b"JFIF"), 422),
        (b"\xff\xd8" + segment(0xDA, b"\x00") + frame(800, 600), 422),
        (b"\xff\xd8\xff\xc0\x00\x11\x08", 422),
        (b"\xff\xd8" + frame(0, 600), 422),
    ],
    ids=["large", "small", "thumbnail", "fill", "table", "no-frame", "data-first", "cut", "empty"],
)
def test_the_size_of_a_jpeg_is_that_of_its_frame_header(service, tika, data, expected):
    claimed = "10" if expected == 413 else "20000"
    tika.probe = {"Content-Type": "image/jpeg", "tiff:ImageWidth": claimed,
                  "tiff:ImageLength": claimed}
    tika.full = {"Content-Type": "image/jpeg", "tk:content": "Schild"}

    assert service.post(data)[0] == expected


@pytest.mark.parametrize("order", ["<", ">"])
def test_the_pages_of_a_tiff_are_counted(service, tika, order):
    tika.probe = {"Content-Type": "image/tiff"}
    tika.full = {"Content-Type": "image/tiff", "tk:content": "zwei Seiten"}

    status, body, _ = service.post(tiff([(100, 200), (300, 400)], order))

    assert (status, body["pages"], body["ocr_pages"]) == (200, 2, 2)


@pytest.mark.parametrize(
    ("content_type", "data", "text"),
    [
        ("text/plain; charset=windows-1252", "a*b_c <tag> ä\n".encode(), "a*b_c <tag> ä\n"),
        ("text/plain; charset=windows-1252", "Größe".encode("cp1252"), "Größe"),
        ("text/plain; charset=UTF-16LE", "Größe".encode("utf-16"), "Größe"),
        ("application/json; charset=UTF-8", b'{"a_b": "*x*"}', '{"a_b": "*x*"}'),
    ],
)
def test_a_text_file_is_passed_on_as_it_is(service, tika, content_type, data, text):
    tika.probe = {"Content-Type": content_type}

    status, body, _ = service.post(data)

    assert (status, body["text"], body["format"]) == (200, text, "plain")
    assert tika.calls == [("workplace-probe", "ignore")], "no second parse, no text back"


@pytest.mark.parametrize(
    ("content_type", "data", "expected"),
    [
        # Characters of several bytes lie across two pieces.
        ("text/plain", ("\U0001f600" + "ä€" * 40).encode(), "\U0001f600" + "ä€" * 4 + "ä"),
        ("text/plain; charset=windows-1252", b"Gr\xf6\xdfe " * 20, "Größe Größ"),
        ("text/plain; charset=UTF-16LE", ("Größe " * 20).encode("utf-16"), "Größe Größ"),
    ],
)
def test_a_long_text_file_is_decoded_piece_by_piece_and_cut(
    service, tika, monkeypatch, content_type, data, expected
):
    monkeypatch.setattr(ex, "MAX_CHARS", 10)
    monkeypatch.setattr(ex, "PIECE_BYTES", 7)
    tika.probe = {"Content-Type": content_type}

    status, body, _ = service.post(data)

    assert (status, body["text"], body["truncated"]) == (200, expected, True)
    assert len(ex.plain_text(data, content_type)) <= ex.MAX_CHARS + 2, "never as a whole"


def test_a_control_character_behind_the_cut_still_makes_a_file_no_text(monkeypatch):
    monkeypatch.setattr(ex, "MAX_CHARS", 4)
    monkeypatch.setattr(ex, "PIECE_BYTES", 8)

    assert ex.plain_text(b"a" * 100 + b"\x00", "application/octet-stream") is None
    assert ex.plain_text(b"a" * 100 + b"\x00", "text/plain; charset=windows-1252") is None


@pytest.mark.parametrize("charset", ["base64", "zip", "rot13", "idna", "no-such-charset"])
def test_a_named_encoding_that_is_none_of_text_is_refused(charset):
    assert ex.plain_text(b"\xff\xfe\x01", f"text/plain; charset={charset}") is None


def test_a_utf_8_file_of_an_unknown_type_is_text(service, tika):
    tika.probe = {"Content-Type": "application/x-sh"}

    status, body, _ = service.post(b"#!/bin/sh\necho hi\n")

    assert (status, body["media_type"]) == (200, "text/plain")


# ── what is refused ──────────────────────────────────────────────────────────


def test_a_file_above_the_size_limit_is_refused_and_the_service_stays(service, tika):
    tika.probe = pdf_pages(1)

    status, body, _ = service.post(b"x" * 4097)

    assert (status, body["error"]["code"], body["error"]["limit"]) == (
        413, "file_too_large", 4096)
    assert tika.calls == [], "nothing reaches the parser"
    assert service.post(b"x" * 4096)[0] == 200


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Transfer-Encoding": "chunked"}, (411, "length_required")),
        ({}, (411, "length_required")),
        ({"Content-Length": "0"}, (400, "bad_request")),
        ({"Content-Length": "-1"}, (400, "bad_request")),
    ],
)
def test_a_request_without_a_length_is_refused(service, headers, expected):
    assert code(service.request("POST", "/v1/extract", None, headers)) == expected
    assert service.request("GET", "/healthz")[0] == 200


@pytest.mark.parametrize(
    ("probe", "expected", "limit"),
    [
        (pdf_pages(11), (413, "too_many_pages"), 10),
        (pdf_pages(5, ocr=4), (413, "too_many_scanned_pages"), 3),
        # Without the count of pages read by OCR, each page is taken for one.
        ({"Content-Type": PDF, "xmpTPg:NPages": "4"}, (413, "too_many_scanned_pages"), 3),
        ({"Content-Type": "image/png", "tiff:ImageWidth": "30000",
          "tiff:ImageLength": "30000"}, (413, "image_too_large"), ex.MAX_PIXELS),
    ],
)
def test_pages_and_pixels_have_limits(service, tika, probe, expected, limit):
    tika.probe = probe

    answer = service.post()

    assert code(answer) == expected
    assert answer[1]["error"]["limit"] == limit
    assert [preset for preset, _ in tika.calls] == ["workplace-probe"], "never read with OCR"


def test_a_pdf_within_the_scanned_page_limit_is_read(service, tika):
    tika.probe = pdf_pages(5, ocr=3)

    assert service.post()[0] == 200


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (tiff([(10, 10)] * 4), (413, "too_many_scanned_pages")),
        (tiff([(10, 10), (60000, 60000)]), (413, "image_too_large")),
        (b"II*\x00\xff\xff\xff\xff", (422, "unreadable")),
        (b"II*\x00\x00\x00\x00\x00", (422, "unreadable")),
        # A directory that points at itself.
        (b"II*\x00\x08\x00\x00\x00\x00\x00\x08\x00\x00\x00", (422, "unreadable")),
        (b"II+\x00\x08\x00\x00\x00", (422, "unreadable")),
    ],
)
def test_a_tiff_is_held_to_the_limits(service, tika, data, expected):
    tika.probe = {"Content-Type": "image/tiff"}

    assert code(service.post(data)) == expected


@pytest.mark.parametrize(
    "members",
    [
        {"word/document.xml": b"\0" * 2048, "b": b"\0" * 2048},
        {f"m{index}": b"" for index in range(5)},
    ],
)
def test_a_container_that_unpacks_to_too_much_is_refused_first(
        service, tika, monkeypatch, members):
    monkeypatch.setattr(ex, "MAX_EXPANDED_BYTES", 4000)
    monkeypatch.setattr(ex, "MAX_MEMBERS", 4)

    assert code(service.post(archive(members))) == (413, "content_too_large")
    assert tika.calls == []


def test_a_directory_of_many_entries_is_refused_before_it_is_read(service, tika, monkeypatch):
    data = archive({f"m{index}": b"" for index in range(5)})
    monkeypatch.setattr(ex, "MAX_MEMBERS", 4)
    monkeypatch.setattr(ex.zipfile, "ZipFile", None)  # opening the file would fail

    assert code(service.post(data)) == (413, "content_too_large")


def test_a_broken_container_is_unreadable(service, tika):
    assert code(service.post(b"PK\x03\x04 not a zip")) == (422, "unreadable")
    assert tika.calls == []


def test_a_type_that_is_not_taken_is_refused(service, tika):
    tika.probe = {"Content-Type": "application/zip"}

    assert code(service.post(b"\x00\x01\x02")) == (415, "unsupported_type")
    assert [preset for preset, _ in tika.calls] == ["workplace-probe"]


ENCRYPTED = ("org.apache.tika.exception.EncryptedDocumentException: Unable to process: "
             "document is encrypted\n\tat org.apache.tika")
DAMAGED = "org.apache.tika.exception.TikaException: TIKA-198: Illegal IOException"
TIMED_OUT = "org.apache.tika.exception.TikaTimeoutException: timed out\n\tat x"
FAILED = "tk:exception:container-exception"


@pytest.mark.parametrize(
    ("probe", "expected"),
    [
        ({"Content-Type": PDF, FAILED: ENCRYPTED}, (422, "encrypted")),
        # A protected office file has a type of its own, which is not on the list.
        ({"Content-Type": "application/x-tika-ooxml-protected", FAILED: ENCRYPTED},
         (422, "encrypted")),
        ({"Content-Type": PDF, FAILED: DAMAGED}, (422, "unreadable")),
        ({"Content-Type": PDF, FAILED: TIMED_OUT}, (504, "timeout")),
        ((503, b'{"status":"TIMEOUT","message":"java.lang.RuntimeException"}'),
         (504, "timeout")),
        ((503, b'{"status":"UNSPECIFIED_CRASH"}'), (422, "unreadable")),
        ((503, b'{"status":"OOM"}'), (422, "unreadable")),
        ((503, b"restarting"), (503, "unavailable")),
        ((413, b'{"status":"PAYLOAD_LIMIT_EXCEEDED"}'), (413, "content_too_large")),
        ((429, b'{"status":"CLIENT_UNAVAILABLE_WITHIN_MS"}'), (429, "busy")),
        ((404, b""), (502, "engine_failed")),
    ],
)
def test_each_failure_of_the_parser_has_its_code(service, tika, probe, expected):
    tika.probe = probe

    answer = service.post()

    assert code(answer) == expected
    assert "java" not in json.dumps(answer[1]), "no stack trace reaches the caller"
    assert ("Retry-After" in answer[2]) == (expected[1] in ("busy", "unavailable"))


def test_a_failure_of_the_reading_with_ocr_counts_as_well(service, tika):
    tika.probe = pdf_pages(1, ocr=1)
    tika.full = {"Content-Type": PDF, FAILED: TIMED_OUT, "tk:content": "half of it"}

    assert code(service.post()) == (504, "timeout")


def test_an_answer_of_the_parser_that_is_too_large_is_not_read(service, tika, monkeypatch):
    monkeypatch.setattr(ex, "MAX_ENGINE_BYTES", 10)
    tika.probe = pdf_pages(1)

    assert code(service.post()) == (413, "content_too_large")


@pytest.mark.parametrize(
    "extra",
    [
        {"tk:content": "abcdefghijk"},
        {"tk:content": "ab", "tk:rendering:failed-page": "1"},
        {"tk:content": "ab", "tk:exception:embedded-resource-limit-reached": "true"},
    ],
)
def test_a_text_that_is_not_the_whole_file_says_so(service, tika, monkeypatch, extra):
    monkeypatch.setattr(ex, "MAX_CHARS", 10)
    tika.probe = pdf_pages(1)
    tika.full = {"Content-Type": PDF, **extra}

    status, body, _ = service.post()

    assert (status, body["truncated"]) == (200, True)
    assert len(body["text"]) <= 10


# ── the service itself ───────────────────────────────────────────────────────


def test_a_third_file_waits_outside(service, tika):
    for _ in range(ex.WORKERS):
        assert service.server.slots.acquire(blocking=False)

    answer = service.post()

    assert code(answer) == (429, "busy")
    assert answer[2]["Retry-After"] == str(ex.BUSY_RETRY_SECONDS)
    assert service.request("GET", "/healthz")[0] == 200
    for _ in range(ex.WORKERS):
        service.server.slots.release()
    tika.probe = pdf_pages(1)
    assert service.post()[0] == 200


def test_without_the_parser_it_answers_unavailable(tika):
    address = tika.url
    tika.close()
    running = Service(address, ex.Limits())
    try:
        assert code(running.post()) == (503, "unavailable")
        assert code(running.request("GET", "/healthz")) == (503, "unavailable")
        assert ex.health(running.port) == 1
    finally:
        running.close()


def test_the_health_command_follows_the_service(service):
    assert ex.health(service.port) == 0


@pytest.mark.parametrize(
    ("method", "path", "expected"),
    [
        ("GET", "/v1/extract", (405, "method_not_allowed")),
        ("GET", "/tika", (404, "not_found")),
        ("POST", "/v1/limits", (404, "not_found")),
    ],
)
def test_no_other_address_is_served(service, method, path, expected):
    assert code(service.request(method, path, b"x" if method == "POST" else None)) == expected


def test_the_limits_in_force_are_readable(service):
    status, body, _ = service.request("GET", "/v1/limits")

    assert status == 200
    assert body == {"max_bytes": 4096, "max_pages": 10, "max_ocr_pages": 3,
                    "max_pixels": ex.MAX_PIXELS, "max_characters": ex.MAX_CHARS,
                    "timeout_seconds": ex.TIMEOUT_SECONDS}


def test_the_log_holds_neither_names_nor_content(service, tika, capsys):
    tika.probe = pdf_pages(1)
    tika.full = {"Content-Type": PDF, "tk:content": "Gehaltsliste Anna"}

    service.request("POST", "/v1/extract?name=gehalt.pdf", b"Gehaltsliste",
                    {"Content-Disposition": 'attachment; filename="gehalt.pdf"'})
    service.post(b"Gehaltsliste" * 400)
    # The line is written after the answer: wait for the threads of both requests.
    service.close()

    written = capsys.readouterr()
    log = written.out + written.err
    assert "status=200" in log and "file_too_large" in log
    assert "gehalt" not in log.lower() and "Anna" not in log


def test_the_limits_of_the_operator():
    assert ex.Limits.from_env({}) == ex.Limits(20 * ex.MIB, 500, 50)
    assert ex.Limits.from_env({"EXTRACT_MAX_BYTES": ""}).max_bytes == 20 * ex.MIB
    assert ex.Limits.from_env({"EXTRACT_MAX_BYTES": "1048576", "EXTRACT_MAX_PAGES": "1000",
                               "EXTRACT_MAX_OCR_PAGES": "7"}) == ex.Limits(ex.MIB, 1000, 7)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("EXTRACT_MAX_BYTES", "20MiB"),
        ("EXTRACT_MAX_BYTES", str(101 * 1024 * 1024)),
        ("EXTRACT_MAX_PAGES", "0"),
        ("EXTRACT_MAX_PAGES", "1001"),
        ("EXTRACT_MAX_OCR_PAGES", "-1"),
    ],
)
def test_a_limit_out_of_range_stops_the_start(name, value):
    with pytest.raises(ValueError, match=name):
        ex.Limits.from_env({name: value})


def test_the_engine_must_be_a_plain_http_url():
    with pytest.raises(ValueError):
        ex.Engine("https://qdrant-ingest-tika:9998")

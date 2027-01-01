"""The script of the knowledge-base path of `papaia-ctl person export|erase`
(lib/person_core.py, Fidonis/papaia#866), run as the search server's container runs it
(`python -I -c`), against a small Qdrant REST double.

It finds the person's own collection by the name qdrant-mcp-rbac 0.7.0 derives from the
`sub`, puts her documents back together from their overlapping pieces, and on erase drops
that collection, its meta entry and the grants that name her, and nothing else."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

import pytest

from lib import person_core

ANNA = "3f2b9c1e-0000-4000-8000-000000000001"
BEN = "3f2b9c1e-0000-4000-8000-000000000002"
KEY = "test-api-key-of-qdrant"


def personal(sub: str) -> str:
    return "personal-" + hashlib.sha256(sub.encode("utf-8")).hexdigest()


NOTHING_LEFT = {"personal_collection": 0, "personal_points": 0, "personal_meta": 0,
                "personal_grants": 0}
TEXT = "Erster Absatz über das Projekt.\n\nZweiter Absatz mit dem Termin am Freitag."


def _pieces(sub: str, document_id: str, text: str, size: int, overlap: int) -> list[dict]:
    pieces, start, index = [], 0, 0
    while True:
        end = min(len(text), start + size)
        pieces.append({"owner_sub": sub, "document_id": document_id, "chunk_index": index,
                       "char_start": start, "text": text[start:end], "title": "Notiz",
                       "metadata": {"source": "upload"}, "added_at": "2026-12-01T10:00:00Z"})
        if end == len(text):
            return pieces
        start, index = end - overlap, index + 1


def _matches(payload: dict, flt: dict | None) -> bool:
    if not flt:
        return True
    def one(cond: dict) -> bool:
        return payload.get(cond["key"]) == cond["match"]["value"]
    must = flt.get("must") or []
    should = flt.get("should") or []
    return all(one(c) for c in must) and (not should or any(one(c) for c in should))


class Qdrant:
    def __init__(self) -> None:
        self.collections: dict[str, list[dict]] = {
            personal(ANNA): _pieces(ANNA, "d1", TEXT, 30, 8)
            + _pieces(ANNA, "d2", "Kurz.", 30, 8),
            personal(BEN): _pieces(BEN, "d1", "Bens Notiz", 30, 8),
            "projekte": [{"text": "geteilt", "acl_users": ["anna"]}],
            "_collection_meta": [{"collection": personal(ANNA)}, {"collection": personal(BEN)},
                                 {"collection": "projekte"}],
            "_rbac_acl": [{"role": f"user:{ANNA}", "collection": "projekte", "access": "read"},
                          {"role": "finance", "collection": "projekte", "access": "read"},
                          {"role": f"user:{BEN}", "collection": "projekte", "access": "read"}],
        }
        self.keys: list[str] = []
        self.page = 3
        # Paths that answer 500 once, and collections whose DELETE answers but keeps them.
        self.broken: set[str] = set()
        self.kept: set[str] = set()

    def handle(self, method: str, path: str, body: dict) -> tuple[int, object]:
        parts = [unquote(p) for p in urlparse(path).path.strip("/").split("/")]
        if parts == ["collections"]:
            return 200, {"collections": [{"name": n} for n in self.collections]}
        name = parts[1] if len(parts) > 1 else ""
        points = self.collections.get(name)
        if parts[2:] == ["exists"]:
            return 200, {"exists": points is not None}
        if points is None:
            return 404, None
        key = "/".join(parts[1:])
        if key in self.broken:
            self.broken.discard(key)
            return 500, None
        if method == "DELETE" and len(parts) == 2:
            if name in self.kept:
                return 200, False
            del self.collections[name]
            return 200, True
        flt = body.get("filter")
        found = [p for p in points if _matches(p, flt)]
        if parts[2:] == ["points", "count"]:
            return 200, {"count": len(found)}
        if parts[2:] == ["points", "scroll"]:
            start = int(body.get("offset") or 0)
            page = found[start:start + self.page]
            following = start + self.page if start + self.page < len(found) else None
            # The id of a point stays while the point is there.
            return 200, {"points": [{"id": id(p), "payload": p} for p in page],
                         "next_page_offset": following}
        if parts[2:] == ["points", "delete"]:
            ids = set(body.get("points") or [])
            self.collections[name] = [
                p for p in points
                if not (id(p) in ids if "points" in body else _matches(p, flt))]
            return 200, {"status": "completed"}
        return 400, None


@pytest.fixture()
def qdrant():
    state = Qdrant()

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, method: str) -> None:
            state.keys.append(self.headers.get("api-key", ""))
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            code, result = state.handle(method, self.path, body)
            data = json.dumps({"result": result, "status": "ok"}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._answer("GET")

        def do_POST(self):  # noqa: N802
            self._answer("POST")

        def do_DELETE(self):  # noqa: N802
            self._answer("DELETE")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()


def _run(qdrant: Qdrant, operation: str, sub: str = ANNA) -> dict:
    done = subprocess.run(
        [sys.executable, "-I", "-c", person_core.KNOWLEDGE_SCRIPT],
        input=json.dumps({"operation": operation, "sub": sub}), capture_output=True,
        text=True, timeout=60,
        env={"QDRANT_URL": qdrant.url, "QDRANT_JWT_SECRET": KEY, "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stderr
    return person_core.knowledge_answer(done.stdout)


def test_the_export_puts_the_documents_back_together_and_names_the_grants(qdrant):
    answer = _run(qdrant, "export")

    data = answer["data"]
    assert data["collection"] == personal(ANNA) and data["exists"] is True
    texts = {d["document_id"]: d["text"] for d in data["documents"]}
    assert texts == {"d1": TEXT, "d2": "Kurz."}
    assert data["documents"][0]["title"] == "Notiz"
    assert data["grants"] == [{"collection": "projekte", "access": "read"}]
    # Qdrant's api-key comes from the environment of the container and goes to Qdrant.
    assert set(qdrant.keys) == {KEY}


def test_the_erasure_drops_only_what_belongs_to_the_person(qdrant):
    before = len(qdrant.collections[personal(ANNA)])

    answer = _run(qdrant, "erase")

    assert answer["counts"] == {"personal_collection": 1, "personal_points": before,
                                "personal_grants": 1}
    assert personal(ANNA) not in qdrant.collections
    assert personal(BEN) in qdrant.collections
    assert qdrant.collections["projekte"] == [{"text": "geteilt", "acl_users": ["anna"]}]
    assert {m["collection"] for m in qdrant.collections["_collection_meta"]} == {
        personal(BEN), "projekte"}
    assert [g["role"] for g in qdrant.collections["_rbac_acl"]] == ["finance", f"user:{BEN}"]
    assert _run(qdrant, "check")["counts"] == NOTHING_LEFT


def test_a_step_that_fails_half_way_is_reported_and_a_second_run_finishes_it(qdrant):
    qdrant.broken.add("_collection_meta/points/delete")

    with pytest.raises(person_core.CoreError):
        _run(qdrant, "erase")

    # The collection is gone, its meta entry and the grant are still there, and the check
    # names them.
    assert personal(ANNA) not in qdrant.collections
    assert _run(qdrant, "check")["counts"] == {
        "personal_collection": 0, "personal_points": 0, "personal_meta": 1,
        "personal_grants": 1}

    answer = _run(qdrant, "erase")

    assert answer["counts"] == {"personal_collection": 0, "personal_points": 0,
                                "personal_grants": 1}
    assert _run(qdrant, "check")["counts"] == NOTHING_LEFT


def test_a_collection_that_is_still_there_is_not_reported_as_erased(qdrant):
    qdrant.kept.add(personal(ANNA))

    with pytest.raises(person_core.CoreError):
        _run(qdrant, "erase")

    assert personal(ANNA) in qdrant.collections


def test_the_check_names_an_empty_collection_that_was_left(qdrant):
    qdrant.collections[personal(ANNA)] = []

    counts = _run(qdrant, "check")["counts"]

    assert counts["personal_collection"] == 1 and counts["personal_points"] == 0


def test_the_text_survives_pieces_left_over_from_an_earlier_version(qdrant):
    # A piece that lies inside what earlier pieces cover must not cut the text off.
    base = {"owner_sub": ANNA, "document_id": "d9", "title": "Alt"}
    qdrant.collections[personal(ANNA)] = [
        base | {"chunk_index": 0, "char_start": 0, "text": "abcdefghij"},
        base | {"chunk_index": 1, "char_start": 2, "text": "cd"},
        base | {"chunk_index": 2, "char_start": 8, "text": "ijkl"},
    ]

    (document,) = _run(qdrant, "export")["data"]["documents"]

    assert document["text"] == "abcdefghijkl"


def test_a_person_without_a_collection_is_answered_empty(qdrant):
    stranger = "3f2b9c1e-0000-4000-8000-00000000000f"
    assert _run(qdrant, "export", stranger)["data"]["documents"] == []
    assert _run(qdrant, "erase", stranger)["counts"]["personal_collection"] == 0


def test_an_unreachable_qdrant_is_a_failed_step():
    done = subprocess.run(
        [sys.executable, "-I", "-c", person_core.KNOWLEDGE_SCRIPT],
        input=json.dumps({"operation": "check", "sub": ANNA}), capture_output=True,
        text=True, timeout=60,
        env={"QDRANT_URL": "http://127.0.0.1:9", "PATH": "/usr/bin:/bin"},
    )
    with pytest.raises(person_core.CoreError):
        person_core.knowledge_answer(done.stdout)


@pytest.mark.parametrize("request_doc", [{}, {"operation": "drop", "sub": ANNA},
                                         {"operation": "erase", "sub": "  "}])
def test_a_request_outside_the_three_operations_is_refused(qdrant, request_doc):
    done = subprocess.run(
        [sys.executable, "-I", "-c", person_core.KNOWLEDGE_SCRIPT],
        input=json.dumps(request_doc), capture_output=True, text=True, timeout=60,
        env={"QDRANT_URL": qdrant.url, "PATH": "/usr/bin:/bin"},
    )
    assert json.loads(done.stdout) == {"error": "request"}
    assert personal(ANNA) in qdrant.collections

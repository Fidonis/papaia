"""The differences between two documents (PDF, Word, plain text): which passages were added,
removed and changed, and a Word file that marks them. Runs inside an executor, under the
limits of a run: both files may come from anyone.
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path
from typing import Any

import ooxml

MAX_PASSAGES = 20_000
MAX_PDF_PAGES = 1_000
# Bytes of the changes in the answer to the model; the report holds all of them.
ANSWER_BUDGET = 18_000
TEXT_SHOWN = 800
# Above this many pairs, the passages of a replaced block are paired by their order.
MAX_PAIRING = 40_000
SIMILAR = 0.4
FORMATS = (".pdf", ".docx", ".txt", ".md")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[\"'(\u201e\u00bb]?[A-ZÄÖÜ0-9§])")
_TOKEN = re.compile(r"\w+|\s+|[^\w\s]")
_WORD = re.compile(r"\w+")


class NotComparable(Exception):
    """A document that cannot be compared; `reason` is told to the model."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _text_passages(data: bytes) -> list[str]:
    """Paragraphs where the file separates them with blank lines, else its lines."""
    text = _decode(data).replace("\r\n", "\n").replace("\r", "\n")
    blocks = re.split(r"\n[ \t]*\n", text)
    return blocks if len(blocks) > 1 else text.split("\n")


def _pdf_passages(path: Path) -> list[str]:
    """The text of the pages with lines joined: a PDF knows lines, not paragraphs."""
    from pypdf import PdfReader

    try:
        reader = PdfReader(path)
        if reader.is_encrypted and not reader.decrypt(""):
            raise NotComparable("unreadable", f"{path.name} is protected by a password.")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise NotComparable("too_large", f"{path.name} has more than {MAX_PDF_PAGES} pages.")
        pages = [page.extract_text() or "" for page in reader.pages]
    except NotComparable:
        raise
    except Exception as exc:  # pypdf raises many types on a broken file
        raise NotComparable("unreadable", f"{path.name} is not a readable PDF.") from exc
    if not any(page.strip() for page in pages):
        raise NotComparable(
            "no_text", f"{path.name} has no text layer (a scan); it cannot be compared."
        )
    text = "\n".join(pages)
    # A word divided at the end of a line.
    text = re.sub(r"(?<=\w)-\n(?=[a-zäöüß])", "", text)
    return [block.replace("\n", " ") for block in re.split(r"\n[ \t]*\n", text)]


def passages(path: Path, remarks: list[tuple[str, str]]) -> list[str]:
    """The passages of a file. What of it is compared only in part goes to `remarks`, as
    (label, file name)."""
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return _pdf_passages(path)
    if suffix == ".docx":
        try:
            found, partial = ooxml.passages(path.read_bytes())
        except ooxml.Unreadable as exc:
            raise NotComparable("unreadable", f"{path.name}: {exc}.") from None
        if not any(passage.strip() for passage in found):
            raise NotComparable(
                "no_text", f"{path.name} holds no text (a scan?); it cannot be compared."
            )
        remarks += [(kind, path.name) for kind in partial if (kind, path.name) not in remarks]
        return found
    if suffix in (".txt", ".md"):
        return _text_passages(path.read_bytes())
    raise NotComparable("format", f"{path.name}: only PDF, Word and plain text are compared.")


def units(found: list[str], sentences: bool) -> list[str]:
    """What is compared: paragraphs, or the sentences of the whole text. A PDF knows no
    paragraphs, so with one the breaks of neither document may count."""
    texts = [text for text in (" ".join(p.split()) for p in found) if text]
    if sentences:
        return [s for s in _SENTENCE.split(" ".join(texts)) if s]
    return texts


def words(old: str, new: str) -> list[list[str]]:
    """[operation, text] pieces that turn `old` into `new`."""
    a, b = _TOKEN.findall(old), _TOKEN.findall(new)
    pieces: list[list[str]] = []

    def add(kind: str, tokens: list[str]) -> None:
        if not tokens:
            return
        text = "".join(tokens)
        if pieces and pieces[-1][0] == kind:
            pieces[-1][1] += text
        else:
            pieces.append([kind, text])

    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            add("equal", a[i1:i2])
        else:
            add("delete", a[i1:i2])
            add("insert", b[j1:j2])
    return pieces


def _change(kind: str, old: list[str], i: int | None, new: list[str], j: int | None) -> dict:
    return {
        "type": kind,
        "old_position": None if i is None else i + 1,
        "new_position": None if j is None else j + 1,
        "old_text": None if i is None else old[i],
        "new_text": None if j is None else new[j],
    }


def _replaced(old: list[str], i1: int, i2: int, new: list[str], j1: int, j2: int) -> list[dict]:
    """A replaced block: passages that are alike are one changed passage, the rest are
    removed and added. The order of both documents is kept."""
    pairs: list[tuple[int, int]] = []
    if (i2 - i1) * (j2 - j1) > MAX_PAIRING:
        pairs = list(zip(range(i1, i2), range(j1, j2), strict=False))
    else:
        start = j1
        alike = {j: _WORD.findall(new[j].lower()) for j in range(j1, j2)}
        for i in range(i1, i2):
            matcher = difflib.SequenceMatcher(None, autojunk=False)
            matcher.set_seq2(_WORD.findall(old[i].lower()))
            best, found = SIMILAR, None
            for j in range(start, j2):
                matcher.set_seq1(alike[j])
                if matcher.real_quick_ratio() > best and matcher.quick_ratio() > best:
                    ratio = matcher.ratio()
                    if ratio > best:
                        best, found = ratio, j
            if found is not None:
                pairs.append((i, found))
                start = found + 1
    changes, i, j = [], i1, j1
    for a, b in [*pairs, (i2, j2)]:
        changes += [_change("removed", old, at, new, None) for at in range(i, a)]
        changes += [_change("added", old, None, new, at) for at in range(j, b)]
        if a < i2 and b < j2:
            change = _change("changed", old, a, new, b)
            change["words"] = words(old[a], new[b])
            changes.append(change)
        i, j = a + 1, b + 1
    return changes


def differences(old: list[str], new: list[str]) -> tuple[list[dict], int]:
    """(the changes in order, the number of unchanged passages)."""
    changes: list[dict] = []
    unchanged = 0
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            unchanged += i2 - i1
        elif tag == "delete":
            changes += [_change("removed", old, i, new, None) for i in range(i1, i2)]
        elif tag == "insert":
            changes += [_change("added", old, None, new, j) for j in range(j1, j2)]
        else:
            changes += _replaced(old, i1, i2, new, j1, j2)
    return changes, unchanged


LABELS = {
    "de": {
        "title": "Dokumentenvergleich", "old": "Alt", "new": "Neu", "added": "Hinzugefügt",
        "removed": "Entfernt", "changed": "Geändert", "unchanged": "Unverändert",
        "passage": "Abschnitt", "none": "Keine Unterschiede gefunden.",
        "alternatives": "{name} enthält Stellen, die je nach Programm anders angezeigt "
                        "werden. Alle Fassungen wurden verglichen; bitte diese Stellen im "
                        "Dokument selbst prüfen.",
        "equations": "{name} enthält Formeln. Sie werden nicht vollständig verglichen "
                     "(Gruppierung, Standardklammern, Satz); bitte die Formeln im Dokument "
                     "selbst prüfen.",
    },
    "en": {
        "title": "Document comparison", "old": "Old", "new": "New", "added": "Added",
        "removed": "Removed", "changed": "Changed", "unchanged": "Unchanged",
        "passage": "Passage", "none": "No differences found.",
        "alternatives": "{name} holds places that programs show differently. Every version "
                        "of them was compared; check these places in the document itself.",
        "equations": "{name} holds equations. They are not fully compared (grouping, default "
                     "brackets, layout): check them in the document itself.",
    },
}
RED, GREEN = "C00000", "007A33"


def report(changes: list[dict], summary: dict, old: str, new: str, language: str,
           remarks: list[tuple[str, str]]) -> bytes:
    label = LABELS[language]
    body = [
        ooxml.paragraph(ooxml.run(label["title"]), style="Title"),
        ooxml.paragraph(ooxml.run(f"{label['old']}: {old}\n{label['new']}: {new}")),
        ooxml.table(
            [label[k] for k in ("added", "removed", "changed", "unchanged")],
            [[str(summary[k]) for k in ("added", "removed", "changed", "unchanged")]],
        ),
    ]
    for kind, name in remarks:
        body.append(ooxml.paragraph(ooxml.run(label[kind].format(name=name), bold=True)))
    if not changes:
        body.append(ooxml.paragraph(ooxml.run(label["none"])))
    for change in changes:
        kind = change["type"]
        positions = " → ".join(
            str(p) for p in (change["old_position"], change["new_position"]) if p is not None
        )
        body.append(ooxml.paragraph(
            ooxml.run(f"{label[kind]} · {label['passage']} {positions}"), style="Heading3"
        ))
        if kind == "added":
            runs = ooxml.run(change["new_text"], color=GREEN, underline=True)
        elif kind == "removed":
            runs = ooxml.run(change["old_text"], color=RED, strike=True)
        else:
            marks: dict[str, dict[str, Any]] = {
                "equal": {},
                "delete": {"color": RED, "strike": True},
                "insert": {"color": GREEN, "underline": True},
            }
            runs = "".join(ooxml.run(text, **marks[op]) for op, text in change["words"])
        body.append(ooxml.paragraph(runs))
    return ooxml.new_document("".join(body))


def _shown(change: dict) -> dict:
    """A change as the answer carries it: long texts cut, word pieces only when they fit."""
    shown = dict(change)
    for key in ("old_text", "new_text"):
        if shown[key] and len(shown[key]) > TEXT_SHOWN:
            shown[key] = shown[key][:TEXT_SHOWN] + " […]"
            shown.pop("words", None)
    return shown


def _bytes(entry: dict) -> int:
    return len(json.dumps(entry, ensure_ascii=False).encode("utf-8", "replace"))


def compare(request: dict) -> dict:
    old, new = Path(request["old"]), Path(request["new"])
    sentences = ".pdf" in (old.suffix.lower(), new.suffix.lower())
    remarks: list[tuple[str, str]] = []
    before, after = (units(passages(path, remarks), sentences) for path in (old, new))
    if max(len(before), len(after)) > MAX_PASSAGES:
        raise NotComparable("too_large", f"More than {MAX_PASSAGES} passages.")
    changes, unchanged = differences(before, after)
    summary = {kind: sum(c["type"] == kind for c in changes)
               for kind in ("added", "removed", "changed")}
    summary["unchanged"] = unchanged
    language = request.get("language", "de")
    # Short enough to stay a file name in any script.
    name = f"compare-{old.stem[:25]}-{new.stem[:25]}.docx"
    Path(name).write_bytes(report(changes, summary, old.name, new.name, language, remarks))
    shown, size = [], 0
    for change in changes:
        entry = _shown(change)
        cost = _bytes(entry)
        if size + cost > ANSWER_BUDGET and entry.pop("words", None):
            cost = _bytes(entry)
        if size + cost > ANSWER_BUDGET:
            break
        size += cost
        shown.append(entry)
    return {
        "ok": True,
        "summary": summary,
        "changes": shown,
        "truncated": len(shown) < len(changes),
        "report": name,
        "notes": [LABELS["en"][kind].format(name=name) for kind, name in remarks],
    }

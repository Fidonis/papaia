"""The document programs of the sandbox (`src/ai/sandbox/executor`): PDF, Word and Excel
files from content and templates, and the comparison of two documents.

They run here in the test process, with the libraries the image installs; under the lockdown
of the executor they are tried against the image (test_sandbox_isolation.py).
"""

from __future__ import annotations

import io
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path

import openpyxl
import pytest
from openpyxl.styles import Font
from pypdf import PdfReader
from reportlab.pdfgen.canvas import Canvas

EXECUTOR = Path(__file__).resolve().parents[2] / "src" / "ai" / "sandbox" / "executor"
sys.path.insert(0, str(EXECUTOR))

import compare  # noqa: E402
import documents  # noqa: E402
import ooxml  # noqa: E402


@pytest.fixture
def work(tmp_path, monkeypatch):
    """The working folder of a run and, below TMPDIR, the folder of the template."""
    (tmp_path / "tmp" / "input").mkdir(parents=True)
    (tmp_path / "work").mkdir()
    monkeypatch.chdir(tmp_path / "work")
    monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
    return tmp_path / "work"


def run(capsys, **request) -> dict:
    assert documents.main(json.dumps(request)) == 0
    return json.loads(capsys.readouterr().out.strip().rsplit("\n", 1)[-1])


def template(work: Path, name: str, data: bytes) -> str:
    (work.parent / "tmp" / "input" / name).write_bytes(data)
    return name


def part(path: Path, name: str) -> str:
    with zipfile.ZipFile(path) as package:
        return package.read(name).decode("utf-8")


def png(width: int = 4, height: int = 2) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = struct.pack(">I", zlib.crc32(kind + data))
        return struct.pack(">I", len(data)) + kind + data + crc

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    pixels = zlib.compress((b"\x00" + b"\x20\x40\x60" * width) * height)
    chunks = chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + chunks


CONTENT = [
    {"type": "heading", "text": "Überblick", "level": 1},
    {"type": "paragraph", "text": "Erste Zeile.\nZweite <b>Zeile</b> & mehr."},
    {"type": "numbered", "items": ["eins", "zwei"]},
    {"type": "paragraph", "text": "Dazwischen."},
    {"type": "numbered", "items": ["wieder eins"]},
    {"type": "bullets", "items": ["Punkt"]},
    {"type": "table", "header": ["Position", "Betrag"], "rows": [["A", 10], ["B", None]]},
]


# ── Word ────────────────────────────────────────────────────────────────────


def test_a_word_file_from_content(work, capsys):
    (work / "logo.png").write_bytes(png())
    result = run(
        capsys, op="create", format="docx", name="a.docx", title="Angebot",
        content=[*CONTENT, {"type": "image", "file": "logo.png", "width_cm": 4}],
    )
    assert result == {"ok": True, "file": "a.docx", "notes": []}
    found, _ = ooxml.passages((work / "a.docx").read_bytes())
    assert found[:3] == ["Angebot", "Überblick", "Erste Zeile.\nZweite <b>Zeile</b> & mehr."]
    assert "Betrag" in found and "wieder eins" in found
    numbering = part(work / "a.docx", "word/numbering.xml")
    # Each block is a list of its own, and a numbered one starts at 1 again.
    assert numbering.count("<w:num ") == 3 and numbering.count("<w:startOverride") == 2
    assert "word/media/papaia1.png" in zipfile.ZipFile(work / "a.docx").namelist()


def word_template() -> bytes:
    """A letterhead as Word writes one: a placeholder split across runs, one in the header,
    a place for the content and a list of its own."""
    w = f'xmlns:w="{ooxml.W}"'
    body = (
        '<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>An {{na</w:t></w:r><w:r><w:t>me}}</w:t></w:r></w:p>'
        "<w:p><w:r><w:t>{{title}}</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>{{address}}</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>{{content}}</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>Schluss</w:t></w:r></w:p><w:sectPr/>"
    )
    parts = {
        "[Content_Types].xml": ooxml.CONTENT_TYPES,
        "_rels/.rels": ooxml.ROOT_RELS,
        "word/_rels/document.xml.rels": ooxml.DOCUMENT_RELS,
        "word/document.xml": f"<w:document {w}><w:body>{body}</w:body></w:document>",
        "word/header1.xml": (
            f"<w:hdr {w}><w:p><w:r><w:t>Nr. {{{{number}}}}</w:t></w:r></w:p></w:hdr>"
        ),
        "word/numbering.xml": (
            f'<w:numbering {w}><w:abstractNum w:abstractNumId="4"/>'
            '<w:num w:numId="7"><w:abstractNumId w:val="4"/></w:num></w:numbering>'
        ),
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as package:
        for name, text in parts.items():
            package.writestr(name, text)
    return out.getvalue()


def test_a_word_template_is_filled(work, capsys):
    name = template(work, "template.docx", word_template())
    result = run(
        capsys, op="create", format="docx", name="a.docx", template=name, title="Angebot",
        fields={"name": "Muster GmbH", "address": "Weg 1\n12345 Ort", "number": 7, "x": "?"},
        content=[{"type": "numbered", "items": ["eins"]}],
    )
    assert result["ok"] is True
    assert result["notes"] == ["the template has no placeholder for: x"]
    found, _ = ooxml.passages((work / "a.docx").read_bytes())
    # The title stands where the template wants it, once.
    assert found == ["An Muster GmbH", "Angebot", "Weg 1\n12345 Ort", "eins", "Schluss"]
    document = part(work / "a.docx", "word/document.xml")
    assert "<w:br/>" in document and "<w:b/>" in document
    assert "Nr. 7" in part(work / "a.docx", "word/header1.xml")
    numbering = part(work / "a.docx", "word/numbering.xml")
    assert '<w:numId w:val="8"/>' in document and 'w:numId="8"' in numbering
    assert numbering.index('w:abstractNumId="9"') < numbering.index('<w:num w:numId="7"')


def test_a_template_filled_by_fields_alone_keeps_no_marker(work, capsys):
    name = template(work, "template.docx", word_template())
    result = run(
        capsys, op="create", format="docx", name="a.docx", template=name,
        fields={"name": "Muster GmbH"},
    )
    assert result["notes"] == [
        "placeholders still unfilled in the file: {{address}}, {{number}}, {{title}}"
    ]
    found, _ = ooxml.passages((work / "a.docx").read_bytes())
    assert found == ["An Muster GmbH", "{{title}}", "{{address}}", "", "Schluss"]


def test_a_template_that_is_no_word_file_is_named(work, capsys):
    name = template(work, "template.docx", b"not a zip")
    result = run(capsys, op="create", format="docx", name="a.docx", template=name)
    assert result["ok"] is False and result["reason"] == "unreadable"


def test_the_lists_stand_before_the_clean_up_mark(work, capsys):
    source = io.BytesIO(word_template())
    out = io.BytesIO()
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(out, "w") as new:
        for name in old.namelist():
            data = old.read(name)
            if name == "word/numbering.xml":
                data = data.replace(
                    b"</w:numbering>", b'<w:numIdMacAtCleanup w:val="7"/></w:numbering>'
                )
            new.writestr(name, data)
    name = template(work, "template.docx", out.getvalue())
    run(capsys, op="create", format="docx", name="a.docx", template=name,
        content=[{"type": "bullets", "items": ["x"]}])
    numbering = part(work / "a.docx", "word/numbering.xml")
    assert numbering.index('w:numId="8"') < numbering.index("numIdMacAtCleanup")


def test_an_image_has_to_be_one(work, capsys):
    (work / "x.png").write_bytes(b"GIF89a")
    result = run(
        capsys, op="create", format="docx", name="a.docx",
        content=[{"type": "image", "file": "x.png"}],
    )
    assert result["ok"] is False


# ── Excel ───────────────────────────────────────────────────────────────────


def test_a_workbook_from_sheets_keeps_text_as_text(work, capsys):
    sheets = [{"name": "Werte", "header": ["Name", "Wert"],
               "rows": [["=HYPERLINK(\"http://x\")", 3], ["b", True]]}]
    assert run(capsys, op="create", format="xlsx", name="a.xlsx", sheets=sheets)["ok"]
    book = openpyxl.load_workbook(work / "a.xlsx")
    assert book.sheetnames == ["Werte"]
    sheet = book["Werte"]
    assert sheet["A2"].data_type == "s" and sheet["A2"].value.startswith("=HYPERLINK")
    assert sheet["B2"].value == 3 and sheet["B3"].value is True


def test_an_excel_template_is_filled_and_its_formulas_count(work, capsys):
    source = openpyxl.Workbook()
    sheet = source.active
    sheet.title = "Rechnung"
    sheet["A1"] = "Kunde: {{kunde}}"
    sheet["A2"] = "{{netto}}"
    sheet["B2"] = "=A2*1.19"
    sheet["A2"].font = Font(bold=True)
    buffer = io.BytesIO()
    source.save(buffer)
    name = template(work, "template.xlsx", buffer.getvalue())
    result = run(
        capsys, op="create", format="xlsx", name="a.xlsx", template=name,
        fields={"kunde": "=1+1", "netto": 100},
        sheets=[{"name": "Rechnung", "header": ["ignored"], "rows": [["x", 1]]}],
    )
    assert result["ok"] and result["notes"] == []
    filled = openpyxl.load_workbook(work / "a.xlsx")["Rechnung"]
    assert filled["A1"].value == "Kunde: =1+1" and filled["A1"].data_type == "s"
    assert filled["A2"].value == 100 and filled["A2"].font.bold
    assert filled["B2"].value == "=A2*1.19"
    assert [c.value for c in filled[3]] == ["x", 1]


def test_rows_follow_the_last_value_and_open_placeholders_are_named(work, capsys):
    source = openpyxl.Workbook()
    sheet = source.active
    sheet.title = "Liste"
    sheet["A1"] = "Stand {{datum}}"
    sheet["A200"].font = Font(bold=True)
    buffer = io.BytesIO()
    source.save(buffer)
    name = template(work, "template.xlsx", buffer.getvalue())
    result = run(
        capsys, op="create", format="xlsx", name="a.xlsx", template=name,
        sheets=[{"name": "Liste", "rows": [["erste"]]}],
    )
    assert result["notes"] == ["placeholders still unfilled in the file: {{datum}}"]
    assert openpyxl.load_workbook(work / "a.xlsx")["Liste"]["A2"].value == "erste"


# ── PDF ─────────────────────────────────────────────────────────────────────


def letterhead(*marks: str) -> bytes:
    out = io.BytesIO()
    canvas = Canvas(out, pagesize=(595, 842))
    for mark in marks:
        canvas.drawString(72, 800, mark)
        canvas.showPage()
    canvas.save()
    return out.getvalue()


def pages(path: Path) -> list[str]:
    return [page.extract_text() for page in PdfReader(path).pages]


def test_a_pdf_from_content(work, capsys):
    (work / "logo.png").write_bytes(png(2000, 4000))
    result = run(
        capsys, op="create", format="pdf", name="a.pdf", title="Angebot",
        content=[*CONTENT, {"type": "image", "file": "logo.png", "width_cm": 16}],
    )
    assert result["ok"] is True
    text = "\n".join(pages(work / "a.pdf"))
    assert "Überblick" in text and "Zweite <b>Zeile</b> & mehr." in text and "Betrag" in text


def test_a_pdf_on_a_letterhead(work, capsys):
    name = template(work, "template.pdf", letterhead("FIRSTSHEET", "NEXTSHEET"))
    result = run(
        capsys, op="create", format="pdf", name="a.pdf", template=name,
        margins_mm={"top": 60},
        content=[{"type": "paragraph", "text": "Seite eins."}, {"type": "page_break"},
                 {"type": "paragraph", "text": "Seite zwei."}, {"type": "page_break"},
                 {"type": "paragraph", "text": "Seite drei."}],
    )
    assert result["ok"] is True
    first, second, third = pages(work / "a.pdf")
    assert "FIRSTSHEET" in first and "Seite eins." in first and "NEXTSHEET" not in first
    assert "NEXTSHEET" in second and "Seite zwei." in second and "FIRSTSHEET" not in second
    assert "NEXTSHEET" in third and "Seite drei." in third and "Seite zwei." not in third


# ── comparison ──────────────────────────────────────────────────────────────

TEXT = [
    "Der Vertrag läuft zwölf Monate.",
    "Die Vergütung beträgt 1.000 Euro im Monat.",
    "Gerichtsstand ist Berlin.",
]


def docx(work: Path, name: str, paragraphs: list[str]) -> str:
    (work / name).write_bytes(
        ooxml.new_document("".join(ooxml.paragraph(ooxml.run(p)) for p in paragraphs))
    )
    return name


def test_the_same_text_as_word_and_as_pdf_has_no_differences(work, capsys):
    docx(work, "a.docx", ["Vertrag", *TEXT])
    out = io.BytesIO()
    canvas = Canvas(out)
    for number, line in enumerate(
        ["Vertrag", "Der Vertrag läuft zwölf", "Monate. Die Vergütung beträgt 1.000 Euro im",
         "Monat. Gerichtsstand ist Berlin."]
    ):
        canvas.drawString(72, 700 - 16 * number, line)
    canvas.save()
    (work / "b.pdf").write_bytes(out.getvalue())
    result = run(capsys, op="compare", old="a.docx", new="b.pdf")
    assert result["ok"] is True and result["changes"] == []
    assert result["summary"]["added"] == result["summary"]["removed"] == 0


def test_added_removed_and_changed_passages_and_a_report(work, capsys):
    docx(work, "alt.docx", TEXT)
    (work / "neu.txt").write_text(
        "Der Vertrag läuft zwölf Monate.\n\nDie Vergütung beträgt 1.200 Euro im Monat.\n\n"
        "Die Kündigung bedarf der Schriftform.\n",
        "utf-8",
    )
    result = run(capsys, op="compare", old="alt.docx", new="neu.txt", language="en")
    assert result["summary"] == {"added": 1, "removed": 1, "changed": 1, "unchanged": 1}
    changed, removed, added = sorted(result["changes"], key=lambda c: ["changed", "removed",
                                     "added"].index(c["type"]))
    assert changed["old_position"] == changed["new_position"] == 2
    assert ["delete", "000"] in changed["words"] and ["insert", "200"] in changed["words"]
    assert "".join(t for op, t in changed["words"] if op != "insert") == TEXT[1]
    assert removed["old_text"] == "Gerichtsstand ist Berlin." and removed["new_position"] is None
    assert added["new_text"] == "Die Kündigung bedarf der Schriftform."
    assert result["truncated"] is False
    marked, _ = ooxml.passages((work / result["report"]).read_bytes())
    assert marked[0] == "Document comparison" and added["new_text"] in marked


def test_unrelated_sentences_are_not_one_change():
    changes, unchanged = compare.differences(
        ["Die Lieferung erfolgt an die Anschrift des Kunden."],
        ["Der Betreiber sichert die Daten an jedem Werktag."],
    )
    assert [c["type"] for c in changes] == ["removed", "added"] and unchanged == 0


def test_a_large_change_stays_in_the_answer_without_its_words(work, capsys):
    old = " ".join(f"wort{n}" for n in range(3000))
    (work / "a.txt").write_text(old, "utf-8")
    (work / "b.txt").write_text(old.replace("wort7 ", "anders "), "utf-8")
    result = run(capsys, op="compare", old="a.txt", new="b.txt")
    [change] = result["changes"]
    assert change["type"] == "changed" and "words" not in change
    assert change["old_text"].endswith("[…]")


def test_the_answer_says_when_it_holds_only_the_first_changes(work, capsys):
    (work / "a.txt").write_text("\n\n".join(f"Alt Nummer {n}." for n in range(2000)), "utf-8")
    (work / "b.txt").write_text("", "utf-8")
    result = run(capsys, op="compare", old="a.txt", new="b.txt")
    assert result["truncated"] is True and 0 < len(result["changes"]) < 2000
    assert result["summary"]["removed"] == 2000
    assert len(json.dumps(result, ensure_ascii=False).encode()) < 24 * 1024


@pytest.mark.parametrize(
    ("name", "data", "reason"),
    [
        ("scan.pdf", letterhead(""), "no_text"),
        ("broken.pdf", b"%PDF-1.4 nothing", "unreadable"),
        ("broken.docx", b"PK\x03\x04 nothing", "unreadable"),
        ("table.xlsx", b"x", "format"),
    ],
    ids=["scan", "pdf", "docx", "format"],
)
def test_what_cannot_be_compared_is_named(work, capsys, name, data, reason):
    (work / name).write_bytes(data)
    (work / "other.txt").write_text("Text.", "utf-8")
    result = run(capsys, op="compare", old=name, new="other.txt")
    assert result["ok"] is False and result["reason"] == reason


def test_a_word_file_without_text_cannot_be_compared(work, capsys):
    docx(work, "scan.docx", [""])
    (work / "other.txt").write_text("Text.", "utf-8")
    result = run(capsys, op="compare", old="scan.docx", new="other.txt")
    assert result["reason"] == "no_text"


def test_a_text_box_counts_once(work):
    w = f'xmlns:w="{ooxml.W}" xmlns:mc="urn:mc"'
    box = "<w:txbxContent><w:p><w:r><w:t>Im Kasten</w:t></w:r></w:p></w:txbxContent>"
    body = (
        "<w:p><w:r><w:t>Außen</w:t></w:r><w:r><mc:AlternateContent>"
        f"<mc:Choice>{box}</mc:Choice><mc:Fallback>{box}</mc:Fallback>"
        "</mc:AlternateContent></w:r></w:p>"
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as package:
        document = f"<w:document {w}><w:body>{body}</w:body></w:document>"
        package.writestr("word/document.xml", document)
    assert ooxml.passages(out.getvalue()) == (["Außen", "Im Kasten"], [])


def word(work: Path, name: str, body: str, parts: dict[str, str | bytes] | None = None) -> str:
    """A Word file with this body XML, as an unusual or hostile program could write it."""
    spaces = f'xmlns:w="{ooxml.W}" xmlns:m="{ooxml.M}" xmlns:mc="urn:mc"'
    held = {"word/document.xml": f"<w:document {spaces}><w:body>{body}</w:body></w:document>"}
    with zipfile.ZipFile(work / name, "w") as package:
        for path, content in {**held, **(parts or {})}.items():
            package.writestr(path, content)
    return name


def p(content: str) -> str:
    return f"<w:p>{content}</w:p>"


def r(text: str) -> str:
    return f"<w:r><w:t>{text}</w:t></w:r>"


def alternate(choice: str, fallback: str) -> str:
    return (
        f"<mc:AlternateContent><mc:Choice>{choice}</mc:Choice>"
        f"<mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent>"
    )


def equation(content: str) -> str:
    return p(f"<m:oMath>{content}</m:oMath>")


def letters(text: str) -> str:
    return f"<m:r><m:t>{text}</m:t></m:r>"


def symbol(code: str) -> str:
    return f'<w:r><w:sym w:font="Wingdings" w:char="{code}"/></w:r>'


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        # A program that does not know what the choice requires shows the fallback.
        (p(alternate(r("100"), r("100"))), p(alternate(r("100"), r("1000"))), ["b.docx"]),
        (equation(letters("x=100")), equation(letters("x=1000")), ["a.docx", "b.docx"]),
        (equation(f"<m:f><m:num>{letters('a')}</m:num><m:den>{letters('b')}</m:den></m:f>"),
         equation(letters("ab")), ["a.docx", "b.docx"]),
        (equation(f'<m:nary><m:naryPr><m:chr m:val="∑"/></m:naryPr>{letters("x")}</m:nary>'),
         equation(f'<m:nary><m:naryPr><m:chr m:val="∏"/></m:naryPr>{letters("x")}</m:nary>'),
         ["a.docx", "b.docx"]),
        (p(r("Ja ") + symbol("F06F")), p(r("Ja ") + symbol("F0FE")), []),
        (p("<w:r><w:noBreakHyphen/><w:t>5</w:t></w:r>"), p(r("5")), []),
    ],
    ids=["fallback", "equation", "fraction", "operator", "symbol", "hyphen"],
)
def test_a_difference_in_any_form_of_text_is_found(work, capsys, old, new, named):
    word(work, "a.docx", old)
    word(work, "b.docx", new)
    result = run(capsys, op="compare", old="a.docx", new="b.docx")
    assert result["ok"] is True and result["changes"]
    assert [note.split(" holds ")[0] for note in result["notes"]] == named
    marked, _ = ooxml.passages((work / result["report"]).read_bytes())
    for name in named:
        assert any(line.startswith(f"{name} enthält ") for line in marked)


@pytest.mark.parametrize(
    ("body", "read"),
    [
        (p(alternate(r("100"), r("1000"))), ["100 | 1000"]),
        (alternate(p(r("neu")), p(r("alt"))), ["neu", "alt"]),
        # An emoji: only the fallback holds text.
        (p(r("Gut ") + alternate("<w:r><mc:symEx/></w:r>", r("\U0001f600"))),
         ["Gut \U0001f600"]),
        # Branches that differ in nothing but a hyphen, a tab or a break.
        (p(alternate(r("5"), "<w:r><w:noBreakHyphen/><w:t>5</w:t></w:r>")), ["5 | -5"]),
        (p(alternate(r("ab"), "<w:r><w:t>a</w:t><w:tab/><w:t>b</w:t></w:r>")), ["ab | a\tb"]),
        (p(alternate(r("ab"), "<w:r><w:t>a</w:t><w:br/><w:t>b</w:t></w:r>")), ["ab | a\nb"]),
    ],
    ids=["inline", "paragraphs", "fallback-only", "hyphen", "tab", "break"],
)
def test_every_branch_that_reads_differently_is_read(work, body, read):
    word(work, "a.docx", body)
    assert ooxml.passages((work / "a.docx").read_bytes()) == (read, ["alternatives"])


def test_equations_that_read_alike_are_named_as_compared_in_part(work, capsys):
    # Grouping and default brackets are not in the text: the result has to say so.
    word(work, "a.docx", equation(f"<m:d><m:e>{letters('b+c')}</m:e></m:d>"))
    word(work, "b.docx", equation(letters("b+c")))
    result = run(capsys, op="compare", old="a.docx", new="b.docx")
    assert result["ok"] is True and result["changes"] == []
    assert [n.split(" holds equations.")[0] for n in result["notes"]] == ["a.docx", "b.docx"]
    marked, _ = ooxml.passages((work / result["report"]).read_bytes())
    assert any(line.startswith("b.docx enthält Formeln.") for line in marked)


def test_imported_content_is_not_passed_over(work, capsys):
    word(work, "a.docx", p(r("Text.")) + "<w:altChunk/>")
    (work / "b.txt").write_text("Text.", "utf-8")
    result = run(capsys, op="compare", old="a.docx", new="b.txt")
    assert result["ok"] is False and result["reason"] == "unreadable"
    assert "altChunk" in result["detail"]


def test_the_part_the_package_names_is_the_one_read(work):
    relations = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    rels = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{relations}/officeDocument" Target="word/other.xml"/>'
        "</Relationships>"
    )
    shown = f'<w:document xmlns:w="{ooxml.W}"><w:body>{p(r("Shown"))}</w:body></w:document>'
    word(work, "a.docx", p(r("Decoy")), {"_rels/.rels": rels, "word/other.xml": shown})
    assert ooxml.passages((work / "a.docx").read_bytes()) == (["Shown"], [])


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "utf-16-le", "utf-16-be"])
def test_a_document_type_is_refused(work, encoding):
    declared = "UTF-8" if encoding == "utf-8" else "UTF-16"
    xml = (
        f'<?xml version="1.0" encoding="{declared}"?>'
        '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'
    )
    word(work, "a.docx", "", {"word/document.xml": xml.encode(encoding)})
    with pytest.raises(ooxml.Unreadable, match="document type"):
        ooxml.passages((work / "a.docx").read_bytes())


def test_a_part_in_utf_16_without_a_document_type_is_read(work):
    xml = f'<w:document xmlns:w="{ooxml.W}"><w:body>{p(r("Text"))}</w:body></w:document>'
    word(work, "a.docx", "", {"word/document.xml": xml.encode("utf-16")})
    assert ooxml.passages((work / "a.docx").read_bytes()) == (["Text"], [])

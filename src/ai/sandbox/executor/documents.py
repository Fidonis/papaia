"""The two document operations of the sandbox: build a PDF, Word or Excel file, with a
template of the installation where one is named, and compare two documents.

A program of the image, not code of a model, but it reads files that may come from anyone,
so it runs like any run: a fresh process under the lockdown of the executor (runner.py).
The request is JSON; the answer is one JSON line on standard output.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import compare
import ooxml

HEADING_SIZES = {1: 32, 2: 28, 3: 24}
MAX_WIDTH_CM = 16.0
# Page margins in millimetres on a PDF letterhead; a template's settings may change them.
MARGINS = {"top": 45, "bottom": 25, "left": 25, "right": 20}


class Unusable(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _image(name: str) -> bytes:
    path = Path(name)
    if path.name != name or not path.is_file():
        raise Unusable("missing_file", f"The image {name!r} is not a file of this conversation.")
    return path.read_bytes()


# ── Word ────────────────────────────────────────────────────────────────────


def _docx_body(
    request: dict, styles: dict[str, str], lists: ooxml.Lists, title: bool
) -> tuple[str, list[tuple[str, bytes]]]:
    images: list[tuple[str, bytes]] = []
    parts: list[str] = []

    def heading(text: str, level: int) -> str:
        style = styles.get(f"heading {level}")
        if style:
            return ooxml.paragraph(ooxml.run(text), style=style)
        return ooxml.paragraph(ooxml.run(text, bold=True, size=HEADING_SIZES[level]))

    if title and request.get("title"):
        style = styles.get("title")
        parts.append(
            ooxml.paragraph(ooxml.run(request["title"]), style=style)
            if style
            else ooxml.paragraph(ooxml.run(request["title"], bold=True, size=40))
        )
    for block in request.get("content", []):
        kind = block["type"]
        if kind == "heading":
            parts.append(heading(block["text"], block.get("level", 1)))
        elif kind == "paragraph":
            parts.append(ooxml.paragraph(ooxml.run(block["text"])))
        elif kind in ("bullets", "numbered"):
            number = lists.add(kind == "numbered")
            parts += [ooxml.paragraph(ooxml.run(_text(i)), numbering=number)
                      for i in block["items"]]
        elif kind == "table":
            parts.append(ooxml.table(
                [_text(c) for c in block.get("header", [])],
                [[_text(c) for c in row] for row in block["rows"]],
            ))
        elif kind == "image":
            data = _image(block["file"])
            extension, width, height = ooxml.picture_size(data)
            images.append((extension, data))
            wanted = min(float(block.get("width_cm", MAX_WIDTH_CM)), MAX_WIDTH_CM)
            parts.append(ooxml.picture(len(images), width, height, wanted))
        elif kind == "page_break":
            parts.append(ooxml.page_break())
    return "".join(parts), images


def _docx(request: dict, template: bytes | None, notes: list[str]) -> bytes:
    if template is None:
        lists = ooxml.Lists()
        styles = {"title": "Title", **{f"heading {n}": f"Heading{n}" for n in (1, 2, 3)}}
        body, images = _docx_body(request, styles, lists, title=True)
        return ooxml.new_document(body, images, lists)
    lists = ooxml.Lists(ooxml.first_free_list_id(template))
    fields = {name: _text(value) for name, value in request.get("fields", {}).items()}
    if request.get("title"):
        fields.setdefault("title", request["title"])
    # A template with a place for the title gets it there only.
    title = "title" not in ooxml.placeholders(template)
    body, images = _docx_body(request, ooxml.style_ids(template), lists, title)
    result, filled = ooxml.fill_template(template, fields, body, images, lists)
    _report(notes, set(request.get("fields", {})) - filled,
            ooxml.placeholders(template) - filled - {ooxml.CONTENT_MARK})
    return result


def _report(notes: list[str], unused: set[str], left: set[str]) -> None:
    """What the model has to know before the file goes to anyone."""
    if unused:
        notes.append(f"the template has no placeholder for: {', '.join(sorted(unused))}"[:300])
    if left:
        names = ", ".join("{{" + name + "}}" for name in sorted(left))
        notes.append(f"placeholders still unfilled in the file: {names}"[:300])


# ── Excel ───────────────────────────────────────────────────────────────────


def _xlsx(request: dict, template: bytes | None, notes: list[str]) -> bytes:
    import openpyxl
    from openpyxl.styles import Font

    if template is None:
        book = openpyxl.Workbook()
        blank = book.active
    else:
        try:
            book = openpyxl.load_workbook(io.BytesIO(template))
        except Exception as exc:  # openpyxl raises many types on a broken file
            raise Unusable("template", "The template is not a readable Excel file.") from exc
        blank = None
    fields = {name: _text(value) for name, value in request.get("fields", {}).items()}
    filled: set[str] = set()
    left: set[str] = set()

    def fill(value: str) -> str:
        def one(match):
            name = match.group(1)
            if name not in fields:
                left.add(name)
                return match.group(0)
            filled.add(name)
            return fields[name]

        return ooxml.PLACEHOLDER.sub(one, value)

    def put(cell, value: Any) -> None:
        if isinstance(value, str):
            cell.value = ooxml.clean(value)[:32_000]
            # Text stays text: a value from a document never becomes a formula.
            cell.data_type = "s"
        else:
            cell.value = value

    if template is not None:
        for sheet in book.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and "{{" in cell.value:
                        alone = ooxml.PLACEHOLDER.fullmatch(cell.value.strip())
                        value = request.get("fields", {}).get(alone.group(1)) if alone else None
                        if type(value) in (int, float):
                            # A number stays one, so the template's formulas count it.
                            filled.add(alone.group(1))
                            cell.value = value
                            continue
                        replaced = fill(cell.value)
                        if replaced != cell.value:
                            put(cell, replaced)
    if request.get("title"):
        book.properties.title = request["title"]
    for spec in request.get("sheets", []):
        name = spec["name"]
        if name in book.sheetnames:
            sheet = book[name]
        else:
            sheet = book.create_sheet(name)
        # Below the last value: `max_row` also counts rows that are only formatted.
        last = max(
            (c.row for row in sheet.iter_rows() for c in row if c.value is not None), default=0
        )
        empty, at = not last, last + 1
        header = spec.get("header", [])
        if header and empty:
            for column, value in enumerate(header, start=1):
                put(sheet.cell(at, column), _text(value))
                sheet.cell(at, column).font = Font(bold=True)
                letter = sheet.cell(at, column).column_letter
                longest = max(len(_text(r[column - 1])) for r in [header, *spec["rows"]]
                              if len(r) >= column)
                sheet.column_dimensions[letter].width = min(max(longest + 2, 10), 60)
            at += 1
        for row in spec["rows"]:
            for column, value in enumerate(row, start=1):
                put(sheet.cell(at, column), value)
            at += 1
    if blank is not None and len(book.sheetnames) > 1:
        book.remove(blank)
    if template is not None:
        _report(notes, set(fields) - filled, left)
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


# ── PDF ─────────────────────────────────────────────────────────────────────


def _fonts() -> tuple[str, str]:
    """DejaVu from matplotlib covers more scripts than the standard fonts of PDF."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    found = importlib.util.find_spec("matplotlib")
    if found is None or not found.submodule_search_locations:
        return "Helvetica", "Helvetica-Bold"
    folder = Path(found.submodule_search_locations[0]) / "mpl-data" / "fonts" / "ttf"
    pdfmetrics.registerFont(TTFont("DejaVu", str(folder / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(folder / "DejaVuSans-Bold.ttf")))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold",
                                  italic="DejaVu", boldItalic="DejaVu-Bold")
    return "DejaVu", "DejaVu-Bold"


def _markup(text: str) -> str:
    """Text for a reportlab paragraph, which would read tags as markup."""
    return escape(ooxml.clean(text)).replace("\n", "<br/>")


def _pdf(request: dict, template: bytes | None, margins: dict, notes: list[str]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm, mm
    from reportlab.lib.utils import ImageReader
    from reportlab.platypus import (
        Image,
        ListFlowable,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    regular, bold = _fonts()
    styles = getSampleStyleSheet()
    for style in styles.byName.values():
        if hasattr(style, "fontName"):
            style.fontName = bold if style.name.startswith(("Title", "Heading")) else regular
    letterhead = None
    size = A4
    if template is not None:
        from pypdf import PdfReader

        try:
            letterhead = PdfReader(io.BytesIO(template))
            box = letterhead.pages[0].mediabox
            size = (float(box.width), float(box.height))
        except Exception as exc:
            raise Unusable("template", "The template is not a readable PDF.") from exc
        if request.get("fields"):
            notes.append("a PDF template is a letterhead: fields are not filled into it")
    edges = {**MARGINS, **margins} if letterhead else {
        "top": 25, "bottom": 20, "left": 25, "right": 20}
    out = io.BytesIO()
    document = SimpleDocTemplate(
        out, pagesize=size, title=request.get("title", ""),
        topMargin=edges["top"] * mm, bottomMargin=edges["bottom"] * mm,
        leftMargin=edges["left"] * mm, rightMargin=edges["right"] * mm,
    )
    story: list = []
    if request.get("title"):
        story.append(Paragraph(_markup(request["title"]), styles["Title"]))
    for block in request.get("content", []):
        kind = block["type"]
        if kind == "heading":
            story.append(
                Paragraph(_markup(block["text"]), styles[f"Heading{block.get('level', 1)}"])
            )
        elif kind == "paragraph":
            story.append(Paragraph(_markup(block["text"]), styles["BodyText"]))
        elif kind in ("bullets", "numbered"):
            story.append(ListFlowable(
                [Paragraph(_markup(_text(i)), styles["BodyText"]) for i in block["items"]],
                bulletType="bullet" if kind == "bullets" else "1",
                bulletFontName=regular,
            ))
        elif kind == "table":
            header = block.get("header", [])
            rows = ([header] if header else []) + block["rows"]
            columns = max((len(r) for r in rows), default=0)
            if not columns:
                continue
            cells = [
                [Paragraph(
                    f"<b>{_markup(_text(c))}</b>" if header and number == 0
                    else _markup(_text(c)), styles["BodyText"])
                 for c in [*row, *[""] * (columns - len(row))]]
                for number, row in enumerate(rows)
            ]
            table = Table(cells, colWidths=[document.width / columns] * columns,
                          repeatRows=1 if header else 0)
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story += [table, Spacer(1, 8)]
        elif kind == "image":
            data = _image(block["file"])
            ooxml.picture_size(data)  # refuses what is neither PNG nor JPEG
            width, height = ImageReader(io.BytesIO(data)).getSize()
            wanted = min(float(block.get("width_cm", MAX_WIDTH_CM)) * cm, document.width)
            tall = wanted * height / max(width, 1)
            limit = size[1] - (edges["top"] + edges["bottom"]) * mm - 24
            if tall > limit:
                wanted, tall = wanted * limit / tall, limit
            story.append(Image(io.BytesIO(data), width=wanted, height=tall))
        elif kind == "page_break":
            story.append(PageBreak())
    document.build(story or [Spacer(1, 1)])
    if letterhead is None:
        return out.getvalue()
    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(out.getvalue())))
    for number, page in enumerate(writer.pages):
        # The first sheet of the letterhead under the first page, its second under the rest.
        sheet = letterhead.pages[min(number, len(letterhead.pages) - 1, 1)]
        page.merge_page(sheet, over=False)
    result = io.BytesIO()
    writer.write(result)
    return result.getvalue()


# ── entry ───────────────────────────────────────────────────────────────────


def create(request: dict) -> dict:
    notes: list[str] = []
    template = None
    if request.get("template"):
        # The supervisor put it beside the working folder (executor.py).
        inputs = Path(os.environ.get("TMPDIR", ".")) / "input"
        template = (inputs / request["template"]).read_bytes()
    kind = request["format"]
    try:
        if kind == "docx":
            data = _docx(request, template, notes)
        elif kind == "xlsx":
            data = _xlsx(request, template, notes)
        else:
            data = _pdf(request, template, request.get("margins_mm", {}), notes)
    except ooxml.Unreadable as exc:
        raise Unusable("unreadable", f"{exc}.") from None
    Path(request["name"]).write_bytes(data)
    return {"ok": True, "file": request["name"], "notes": notes}


def main(request: str) -> int:
    spec = json.loads(request)
    answer_to = sys.stdout
    # Libraries may print; only the answer goes to standard output.
    sys.stdout = sys.stderr
    try:
        result = create(spec) if spec["op"] == "create" else compare.compare(spec)
    except (Unusable, compare.NotComparable) as error:
        result = {"ok": False, "reason": error.reason, "detail": error.detail}
    finally:
        sys.stdout = answer_to
    print(json.dumps(result, ensure_ascii=False).encode("utf-8", "replace").decode())
    return 0

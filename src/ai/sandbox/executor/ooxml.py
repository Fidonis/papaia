"""Word files with the standard library (no lxml, whose wheels link an LGPL library): read
the passages of one, fill a template and write a new one.

The files may come from anyone, so this runs only inside an executor, under the limits of a
run. minidom keeps the namespaces and prefixes of a template as they are.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from xml.dom import minidom
from xml.parsers import expat
from xml.sax.saxutils import escape

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
M = "http://schemas.openxmlformats.org/officeDocument/2006/math"
# Uncompressed bytes of all parts: a small archive can unpack to far more.
MAX_UNPACKED = 200 * 1024 * 1024
MAX_PARTS = 2000
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.-]{1,64})\s*\}\}")
CONTENT_MARK = "content"
_FILLED = re.compile(r"word/(document|header\d*|footer\d*)\.xml")
# Characters XML 1.0 has no way to hold.
_UNWRITABLE = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
# The two kinds of branch of alternate content.
_BRANCHES = ("Choice", "Fallback")
# How an equation is set, marked in its text: without a mark a fraction and a product of the
# same letters read alike.
_MATH_MARKS = {"den": "/", "sup": "^", "sub": "_", "rad": "\u221a"}
# The characters of an equation that stand in an attribute: its operator and its brackets.
_MATH_CHARACTERS = ("chr", "begChr", "endChr", "sepChr")


class Unreadable(Exception):
    """The file is no Word document this can read."""


def clean(text: str) -> str:
    return _UNWRITABLE.sub("\ufffd", text)


def open_package(data: bytes) -> zipfile.ZipFile:
    try:
        package = zipfile.ZipFile(io.BytesIO(data))
        parts = package.infolist()
    except (zipfile.BadZipFile, OSError) as exc:
        raise Unreadable("not a Word file") from exc
    if len(parts) > MAX_PARTS or sum(p.file_size for p in parts) > MAX_UNPACKED:
        raise Unreadable("the file unpacks to more than is read")
    return package


def _refuse_document_type(data: bytes) -> None:
    """A document type would allow entities that multiply; Word never writes one. The XML
    parser looks for it itself, so no encoding of a part gets past."""

    def refuse(*_: object) -> None:
        raise Unreadable("the file declares a document type")

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse
    parser.Parse(data, True)


def parse(data: bytes) -> minidom.Document:
    try:
        _refuse_document_type(data)
        return minidom.parseString(data)
    except Unreadable:
        raise
    except Exception as exc:  # expat reports its errors as several types
        raise Unreadable("the file holds broken XML") from exc


def _elements(node: minidom.Node, name: str) -> Iterable[minidom.Element]:
    return node.getElementsByTagNameNS(W, name)


def _text_of(element: minidom.Element) -> str:
    return "".join(c.data for c in element.childNodes if c.nodeType == c.TEXT_NODE)


def paragraph_text(paragraph: minidom.Element, *, every_branch: bool = False) -> str:
    """What a reader sees of a paragraph: tracked insertions count, deletions do not. Of
    alternate content the fallback is left out, unless `every_branch`: then the copies have
    been taken out before, and what is left differs."""
    return _walk(paragraph, every_branch=every_branch, boxes=False)


def _walk(element: minidom.Element, *, every_branch: bool, boxes: bool) -> str:
    """The text below an element as it is compared. `boxes`: text boxes are read in place,
    else they are paragraphs of their own."""
    found: list[str] = []
    stack = [iter(element.childNodes)]
    while stack:
        node = next(stack[-1], None)
        if node is None:
            stack.pop()
            continue
        if node.nodeType != node.ELEMENT_NODE:
            continue
        if node.namespaceURI == W:
            if node.localName == "t":
                found.append(_text_of(node))
                continue
            if node.localName == "tab":
                found.append("\t")
                continue
            if node.localName in ("br", "cr"):
                found.append("\n")
                continue
            if node.localName == "noBreakHyphen":
                found.append("-")
                continue
            if node.localName == "sym":
                # A character of a symbol font, a ticked box for one: its code stands for it.
                found.append(f"[{node.getAttributeNS(W, 'char')}]")
                continue
            if node.localName in ("del", "moveFrom", "instrText", "pPr", "rPr"):
                continue
            if node.localName == "txbxContent" and not boxes:
                continue
            if node.localName == "p":  # reached inside a text box or a branch only
                found.append("\n")
        elif node.namespaceURI == M:
            if node.localName == "t":
                found.append(_text_of(node))
                continue
            if node.localName in _MATH_CHARACTERS:
                found.append(node.getAttributeNS(M, "val"))
                continue
            found.append(_MATH_MARKS.get(node.localName, ""))
        elif node.localName in _BRANCHES:
            if not every_branch:
                if node.localName == "Fallback":
                    continue
            elif _follows_an_element(node):
                found.append(" | ")
        stack.append(iter(node.childNodes))
    return "".join(found)


def _follows_an_element(node: minidom.Node) -> bool:
    before = node.previousSibling
    while before is not None and before.nodeType != before.ELEMENT_NODE:
        before = before.previousSibling
    return before is not None


def _reading(branch: minidom.Element) -> str:
    """A branch of alternate content as it would be compared, text boxes included: what
    reads the same here is the same to a comparison."""
    return " ".join(_walk(branch, every_branch=True, boxes=True).split())


def _prune_branches(document: minidom.Document) -> bool:
    """Alternate content says one thing for several kinds of program (a text box, an emoji).
    Branches that read alike count once. Where they read differently, which one is shown
    depends on the program: every text stays, and True says so."""
    varies = False
    alternates = [
        node for node in document.getElementsByTagName("*") if node.localName == "AlternateContent"
    ]
    # The innermost first, so an outer branch is read without the copies inside it.
    for alternate in reversed(alternates):
        branches = [
            node for node in alternate.childNodes
            if node.nodeType == node.ELEMENT_NODE and node.localName in _BRANCHES
        ]
        texts = [_reading(branch) for branch in branches]
        differs = len(set(texts)) > 1
        varies = varies or differs
        kept: set[str] = set()
        for branch, text in zip(branches, texts, strict=True):
            if text in kept or (differs and not text):
                alternate.removeChild(branch)
            else:
                kept.add(text)
    return varies


def _main_part(package: zipfile.ZipFile) -> str:
    """The part a word processor opens. The package names it; `word/document.xml` is only
    the usual name, and a file may hold both."""
    if "_rels/.rels" in package.namelist():
        for node in parse(package.read("_rels/.rels")).getElementsByTagName("*"):
            kind = node.getAttribute("Type")
            if node.localName == "Relationship" and kind.endswith("/officeDocument"):
                return node.getAttribute("Target").lstrip("/")
    return "word/document.xml"


def _ancestors(node: minidom.Node) -> Iterable[minidom.Node]:
    while node.parentNode is not None:
        node = node.parentNode
        yield node


def _paragraph_of(node: minidom.Node) -> minidom.Node:
    return next(a for a in _ancestors(node) if a.localName == "p" and a.namespaceURI == W)


def _own_texts(paragraph: minidom.Element) -> list[minidom.Element]:
    """The text elements of a paragraph, without those of a text box inside it."""
    return [node for node in _elements(paragraph, "t") if _paragraph_of(node) is paragraph]


def style_ids(data: bytes) -> dict[str, str]:
    """Name (lower case) -> id of the styles of a template. The names of the built-in styles
    are English in every language of Word, their ids are not."""
    package = open_package(data)
    if "word/styles.xml" not in package.namelist():
        return {}
    found: dict[str, str] = {}
    for style in _elements(parse(package.read("word/styles.xml")), "style"):
        names = list(_elements(style, "name"))
        ident = style.getAttributeNS(W, "styleId")
        if names and ident:
            found[names[0].getAttributeNS(W, "val").lower()] = ident
    return found


def passages(data: bytes) -> tuple[list[str], list[str]]:
    """(the paragraphs of the body, table cells included, in reading order; what of the file
    a comparison covers only in part: "alternatives" for places that different programs show
    differently, "equations")."""
    package = open_package(data)
    try:
        document = parse(package.read(_main_part(package)))
    except KeyError as exc:
        raise Unreadable("not a Word file") from exc
    # Content a word processor imports from another part when it opens the file.
    if next(iter(_elements(document, "altChunk")), None) is not None:
        raise Unreadable("it holds imported content (altChunk) that is not read")
    partial = ["equations"] if document.getElementsByTagNameNS(M, "oMath") else []
    if _prune_branches(document):
        partial.insert(0, "alternatives")
    return [paragraph_text(p, every_branch=True) for p in _elements(document, "p")], partial


def placeholders(data: bytes) -> set[str]:
    """The names a template holds `{{name}}` for, in its body, headers and footers."""
    package = open_package(data)
    found: set[str] = set()
    for name in package.namelist():
        if _FILLED.fullmatch(name):
            for paragraph in _elements(parse(package.read(name)), "p"):
                text = "".join(_text_of(t) for t in _own_texts(paragraph))
                found.update(PLACEHOLDER.findall(text))
    return found


def first_free_list_id(data: bytes) -> int:
    """An id above those of the template's own lists."""
    package = open_package(data)
    if "word/numbering.xml" not in package.namelist():
        return 1
    document = parse(package.read("word/numbering.xml"))
    taken = [
        node.getAttributeNS(W, attribute)
        for tag, attribute in (("num", "numId"), ("abstractNum", "abstractNumId"))
        for node in _elements(document, tag)
    ]
    return 1 + max((int(t) for t in taken if t.isdigit()), default=0)


# ── filling a template ──────────────────────────────────────────────────────


def _set_text(element: minidom.Element, text: str) -> None:
    """The text of a `w:t`; a new line becomes a break with a `w:t` of its own."""
    document, parent = element.ownerDocument, element.parentNode
    after = element.nextSibling
    prefix = f"{element.prefix}:" if element.prefix else ""
    for number, line in enumerate(clean(text).split("\n")):
        if number:
            parent.insertBefore(document.createElementNS(W, f"{prefix}br"), after)
            element = document.createElementNS(W, f"{prefix}t")
            parent.insertBefore(element, after)
        for child in list(element.childNodes):
            element.removeChild(child)
        element.appendChild(document.createTextNode(line))
        element.setAttribute("xml:space", "preserve")


def replace_in_paragraph(paragraph: minidom.Element, values: Mapping[str, str]) -> set[str]:
    """Fill `{{name}}` in a paragraph; Word often splits one across several runs. The value
    takes the formatting of the run the placeholder starts in. Returns the names filled."""
    nodes = _own_texts(paragraph)
    texts = [_text_of(node) for node in nodes]
    joined = "".join(texts)
    matches = [m for m in PLACEHOLDER.finditer(joined) if m.group(1) in values]
    if not matches:
        return set()
    starts = [0]
    for text in texts:
        starts.append(starts[-1] + len(text))
    changed = list(texts)
    # From the end, so the offsets of the earlier matches stay valid.
    for match in reversed(matches):
        first = next(i for i in range(len(texts)) if starts[i + 1] > match.start())
        last = next(i for i in range(len(texts)) if starts[i + 1] >= match.end())
        head = changed[first][: match.start() - starts[first]]
        tail = changed[last][match.end() - starts[last] :]
        value = values[match.group(1)]
        if first == last:
            changed[first] = head + value + tail
        else:
            changed[first] = head + value
            for between in range(first + 1, last):
                changed[between] = ""
            changed[last] = tail
    for node, old, new in zip(nodes, texts, changed, strict=True):
        if old != new:
            _set_text(node, new)
    return {m.group(1) for m in matches}


def fill_template(data: bytes, values: Mapping[str, str], body: str,
                  images: Sequence[tuple[str, bytes]] = (),
                  lists: Lists | None = None) -> tuple[bytes, set[str]]:
    """The template with its placeholders filled. `body` (paragraph XML) goes where a
    paragraph holds `{{content}}` alone, else to the end of the document."""
    package = open_package(data)
    names = package.namelist()
    if "word/document.xml" not in names:
        raise Unreadable("the template is not a Word file")
    filled: set[str] = set()
    changed: dict[str, bytes] = {}
    for name in names:
        if not _FILLED.fullmatch(name):
            continue
        document = parse(package.read(name))
        marks = []
        for paragraph in list(_elements(document, "p")):
            found = PLACEHOLDER.fullmatch(paragraph_text(paragraph).strip())
            if found and found.group(1) == CONTENT_MARK and name == "word/document.xml":
                marks.append(paragraph)
                continue
            filled |= replace_in_paragraph(paragraph, values)
        if name == "word/document.xml":
            # The content goes to the first place for it; a place nothing goes to is emptied.
            for spare in marks[1:] if body else marks:
                replace_in_paragraph(spare, {CONTENT_MARK: ""})
            if body:
                _insert(document, marks[0] if marks else None, body)
        changed[name] = document.toxml(encoding="utf-8")
    parts = {n: changed.get(n, package.read(n)) for n in names}
    if images:
        _add_images(parts, images)
    if lists and lists.numbered:
        _register_numbering(parts, lists)
    return _pack(parts), filled


def _insert(document: minidom.Document, mark: minidom.Element | None, body: str) -> None:
    wrapper = minidom.parseString(f'<w:body xmlns:w="{W}" {_DRAWING_NS}>{body}</w:body>')
    holder = list(_elements(document, "body"))
    if not holder:
        raise Unreadable("the template has no body")
    root = document.documentElement
    for prefix, uri in _DECLARED:
        root.setAttribute(f"xmlns:{prefix}", uri)
    nodes = [document.importNode(n, True) for n in wrapper.documentElement.childNodes]
    if mark is not None:
        for node in nodes:
            mark.parentNode.insertBefore(node, mark)
        mark.parentNode.removeChild(mark)
        return
    section = next(
        (c for c in holder[0].childNodes
         if c.nodeType == c.ELEMENT_NODE and c.localName == "sectPr"),
        None,
    )
    for node in nodes:
        holder[0].insertBefore(node, section)


def _register_numbering(parts: dict[str, bytes], lists: Lists) -> None:
    """The lists of the content, added to the template's own."""
    own = parts.get("word/numbering.xml")
    if own is None:
        parts["word/numbering.xml"] = (_HEAD + lists.xml()).encode("utf-8")
    else:
        document = parse(own)
        root = document.documentElement
        ours = minidom.parseString(lists.xml().encode("utf-8")).documentElement
        first = next(iter(_elements(document, "num")), None)
        cleanup = next(iter(_elements(document, "numIdMacAtCleanup")), None)
        for node in ours.childNodes:
            copy = document.importNode(node, True)
            # The schema wants every abstract list before the first list, and the mark of
            # a Mac clean-up last.
            root.insertBefore(copy, first or cleanup if node.localName == "abstractNum"
                              else cleanup)
        parts["word/numbering.xml"] = document.toxml(encoding="utf-8")
    types = parts["[Content_Types].xml"].decode("utf-8")
    if "/word/numbering.xml" not in types:
        types = types.replace("</Types>", (
            '<Override PartName="/word/numbering.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>'))
        parts["[Content_Types].xml"] = types.encode("utf-8")
    _add_relationship(parts, "rIdPapaiaNumbering", "numbering", "numbering.xml")


def _add_relationship(parts: dict[str, bytes], ident: str, kind: str, target: str) -> None:
    path = "word/_rels/document.xml.rels"
    text = parts.get(path, EMPTY_RELS.encode()).decode("utf-8")
    if f'Target="{target}"' not in text:
        relation = (
            f'<Relationship Id="{ident}" Type="http://schemas.openxmlformats.org/'
            f'officeDocument/2006/relationships/{kind}" Target="{target}"/>'
        )
        if "</Relationships>" in text:
            text = text.replace("</Relationships>", relation + "</Relationships>")
        else:
            text = text.replace("/>", ">" + relation + "</Relationships>", 1)
        parts[path] = text.encode("utf-8")


def _add_images(parts: dict[str, bytes], images: Sequence[tuple[str, bytes]]) -> None:
    types = parts["[Content_Types].xml"].decode("utf-8")
    for extension, mime in (("png", "image/png"), ("jpeg", "image/jpeg")):
        if f'Extension="{extension}"' not in types:
            types = types.replace(
                "</Types>", f'<Default Extension="{extension}" ContentType="{mime}"/></Types>'
            )
    parts["[Content_Types].xml"] = types.encode("utf-8")
    for number, (extension, data) in enumerate(images, start=1):
        parts[f"word/media/papaia{number}.{extension}"] = data
        _add_relationship(
            parts, f"rIdPapaiaImage{number}", "image", f"media/papaia{number}.{extension}"
        )


def _pack(parts: Mapping[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as package:
        for name, data in parts.items():
            package.writestr(name, data)
    return out.getvalue()


# ── writing ─────────────────────────────────────────────────────────────────

_DECLARED = (
    ("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"),
    ("wp", "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"),
    ("a", "http://schemas.openxmlformats.org/drawingml/2006/main"),
    ("pic", "http://schemas.openxmlformats.org/drawingml/2006/picture"),
)
_DRAWING_NS = " ".join(f'xmlns:{p}="{u}"' for p, u in _DECLARED)


def run(text: str, *, bold: bool = False, color: str = "", strike: bool = False,
        underline: bool = False, size: int = 0) -> str:
    properties = (
        ("<w:b/>" if bold else "")
        + ("<w:strike/>" if strike else "")
        + (f'<w:color w:val="{color}"/>' if color else "")
        + (f'<w:sz w:val="{size}"/>' if size else "")
        + ('<w:u w:val="single"/>' if underline else "")
    )
    pieces = []
    for number, line in enumerate(clean(text).split("\n")):
        if number:
            pieces.append("<w:br/>")
        pieces.append(f'<w:t xml:space="preserve">{escape(line)}</w:t>')
    if properties:
        properties = f"<w:rPr>{properties}</w:rPr>"
    return f"<w:r>{properties}{''.join(pieces)}</w:r>"


def paragraph(content: str, *, style: str = "", numbering: int = 0) -> str:
    properties = (f'<w:pStyle w:val="{style}"/>' if style else "") + (
        f'<w:numPr><w:ilvl w:val="0"/><w:numId w:val="{numbering}"/></w:numPr>'
        if numbering else ""
    )
    return f"<w:p>{'<w:pPr>' + properties + '</w:pPr>' if properties else ''}{content}</w:p>"


def table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    columns = max([len(header), *(len(r) for r in rows)], default=0)
    if not columns:
        return ""
    border = 'w:val="single" w:sz="4" w:space="0" w:color="808080"'
    borders = "".join(
        f"<w:{side} {border}/>"
        for side in ("top", "left", "bottom", "right", "insideH", "insideV")
    )

    def line(cells: Sequence[str], bold: bool) -> str:
        filled = [*cells, *[""] * (columns - len(cells))]
        return "<w:tr>" + "".join(
            f'<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr>'
            f"{paragraph(run(cell, bold=bold))}</w:tc>"
            for cell in filled
        ) + "</w:tr>"

    grid = "".join(f'<w:gridCol w:w="{9000 // columns}"/>' for _ in range(columns))
    body = (line(header, True) if header else "") + "".join(line(r, False) for r in rows)
    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>{borders}'
        f"</w:tblBorders></w:tblPr><w:tblGrid>{grid}</w:tblGrid>{body}</w:tbl>"
        + paragraph("")
    )


def page_break() -> str:
    return '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'


def picture_size(data: bytes) -> tuple[str, int, int]:
    """(extension, width, height) of a PNG or JPEG in pixels."""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        width, height = struct.unpack(">II", data[16:24])
        return "png", width, height
    if data[:2] == b"\xff\xd8":
        at = 2
        while at + 9 < len(data):
            if data[at] != 0xFF:
                break
            marker, length = data[at + 1], int.from_bytes(data[at + 2 : at + 4], "big")
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                height, width = struct.unpack(">HH", data[at + 5 : at + 9])
                return "jpeg", width, height
            at += 2 + length
    raise Unreadable("an image must be PNG or JPEG")


def picture(number: int, width: int, height: int, width_cm: float) -> str:
    """The paragraph of image `number` (1-based, as _add_images names them)."""
    cx = int(width_cm * 360000)
    cy = int(cx * height / max(width, 1))
    ident = f"rIdPapaiaImage{number}"
    return (
        f'<w:p><w:r><w:drawing><wp:inline><wp:extent cx="{cx}" cy="{cy}"/>'
        f'<wp:docPr id="{1000 + number}" name="Picture {number}"/><a:graphic>'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:pic><pic:nvPicPr><pic:cNvPr id="{number}" name="Picture {number}"/>'
        f'<pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="{ident}"/>'
        "<a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm>"
        f'<a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>'
        "</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
    )


def new_document(body: str, images: Sequence[tuple[str, bytes]] = (),
                 lists: Lists | None = None) -> bytes:
    """A Word file of its own, with headings and lists and no template."""
    parts = {
        "[Content_Types].xml": CONTENT_TYPES.encode(),
        "_rels/.rels": ROOT_RELS.encode(),
        "word/_rels/document.xml.rels": DOCUMENT_RELS.encode(),
        "word/styles.xml": STYLES.encode(),
        "word/numbering.xml": (_HEAD + (lists or Lists()).xml()).encode("utf-8"),
        "word/document.xml": (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{W}" '
            f'{_DRAWING_NS}><w:body>{body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1417" w:right="1417" w:bottom="1134" w:left="1417" '
            'w:header="708" w:footer="708" w:gutter="0"/></w:sectPr></w:body></w:document>'
        ).encode(),
    }
    if images:
        _add_images(parts, images)
    return _pack(parts)


_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
CONTENT_TYPES = _HEAD + (
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/'
    'vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/'
    'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/styles.xml" ContentType="application/'
    'vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    '<Override PartName="/word/numbering.xml" ContentType="application/'
    'vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>'
)
ROOT_RELS = _HEAD + (
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/officeDocument" Target="word/document.xml"/></Relationships>'
)
EMPTY_RELS = _HEAD + (
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    "</Relationships>"
)
DOCUMENT_RELS = _HEAD + (
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/styles" Target="styles.xml"/>'
    '<Relationship Id="rIdPapaiaNumbering" Type="http://schemas.openxmlformats.org/'
    'officeDocument/2006/relationships/numbering" Target="numbering.xml"/></Relationships>'
)


def _style(ident: str, name: str, size: int, bold: bool, level: int | None) -> str:
    outline = f'<w:outlineLvl w:val="{level}"/>' if level is not None else ""
    return (
        f'<w:style w:type="paragraph" w:styleId="{ident}"><w:name w:val="{name}"/>'
        f'<w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:spacing w:before="240" '
        f'w:after="120"/>{outline}</w:pPr><w:rPr>{"<w:b/>" if bold else ""}'
        f'<w:sz w:val="{size}"/></w:rPr></w:style>'
    )


STYLES = _HEAD + (
    f'<w:styles xmlns:w="{W}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" '
    'w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault>'
    '<w:pPrDefault><w:pPr><w:spacing w:after="120"/></w:pPr></w:pPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>'
    "</w:style>"
    + _style("Title", "Title", 40, True, None)
    + _style("Heading1", "heading 1", 32, True, 0)
    + _style("Heading2", "heading 2", 28, True, 1)
    + _style("Heading3", "heading 3", 24, True, 2)
    + "</w:styles>"
)


def _list(number: int, fmt: str, text: str) -> str:
    return (
        f'<w:abstractNum w:abstractNumId="{number}"><w:lvl w:ilvl="0"><w:start w:val="1"/>'
        f'<w:numFmt w:val="{fmt}"/><w:lvlText w:val="{text}"/><w:pPr><w:ind w:left="720" '
        'w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'
    )


class Lists:
    """The lists of one document. Every block is a list of its own, so numbers start at 1;
    `first` is above the ids the template uses."""

    def __init__(self, first: int = 1) -> None:
        self.first = first
        self.numbered: list[bool] = []

    def add(self, numbered: bool) -> int:
        """The list id of a new block."""
        self.numbered.append(numbered)
        return self.first + len(self.numbered) - 1

    def xml(self) -> str:
        abstract = _list(self.first, "bullet", "\u2022") + _list(self.first + 1, "decimal", "%1.")
        restart = '<w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride>'
        lists = "".join(
            f'<w:num w:numId="{self.first + at}">'
            f'<w:abstractNumId w:val="{self.first + numbered}"/>'
            f'{restart if numbered else ""}</w:num>'
            for at, numbered in enumerate(self.numbered)
        )
        return f'<w:numbering xmlns:w="{W}">{abstract}{lists}</w:numbering>'

"""Checks documents that are ZIP archives: Office since 2007, and OpenDocument."""

import html
import re
import zipfile
from io import BytesIO
from typing import Any

import olefile
from deadduck_plugin import offset
from deadduck_text import indicators

from deadduck.plugins.office import vba
from deadduck.plugins.office.check import OLE, Check
from deadduck.plugins.office.old import excel4
from deadduck.plugins.office.package import native

MB = 1024 * 1024
MAX_PART = 64 * MB
MAX_TOTAL = 400 * MB
MAX_PARTS = 5000
RELATION = re.compile(rb"<(?:\w+:)?Relationship\b[^>]*>", re.I)
VALUE = re.compile(rb"\b(Type|Target|TargetMode)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)
FIELD_PART = re.compile(
    rb"<w:instrText\b[^>]*>(?P<text>[^<]*)<|<w:fldSimple\b[^>]*?w:instr\s*=\s*\"(?P<simple>[^\"]*)\""
    rb"|(?P<end><w:fldChar\b[^>]*w:fldCharType\s*=\s*\"(?:begin|separate|end)\")",
)
DDE = re.compile(r"^\s*DDE(?:AUTO)?\s", re.I)
DDE_LINK = re.compile(rb"<(?:\w+:)?ddeLink\b[^>]*>", re.I)
FORMULA = re.compile(rb"<c\b[^>]*?\br=\"(\w+)\"[^>]*>\s*<f\b[^>]*>([^<]+)</f>")
AUTO_NAME = re.compile(rb"_xlnm\.Auto_Open|<definedName\b[^>]*name=\"[^\"]*Auto_?Open", re.I)
HIDDEN = re.compile(rb"<sheet\b[^>]*state=\"(?:hidden|veryHidden)\"", re.I)
LURE = re.compile(
    r"(?:enable|click|press)\W+(?:on\W+)?(?:the\W+)?[\"“”']?(?:enable\W+)?(?:content|editing|macros?)\b"
    r"|(?:inhalt|makros?)\W+aktivieren|activer\W+(?:le\W+contenu|les\W+macros)",
    re.I,
)
# What a document normally consists of. Anything else in it is worth a look.
USUAL = re.compile(
    r"(?:\.(?:xml|rels|vml|png|jpe?g|gif|emf|wmf|tiff?|bmp|svg|wdp|odttf|fntdata|ttf|otf|thmx"
    r"|wav|mp3|m4a|mp4|wmv|rdf|psmdcp|sigs|xsd)|/|^mimetype|(?:printerSettings|activeX)\d*\.bin"
    r"|calcChain\.bin|(?:sheet|workbook|styles|sharedStrings|theme|binaryIndex)\d*\.bin"
    r"|externalLink\d*\.bin|vbaData\.xml|vbaProjectSignature\w*\.bin|vbaProject\.bin|/layout-cache)$",
    re.I,
)
# Parts that load when the document opens. A remote one fetches the next stage by itself.
LOADED = {
    "attachedTemplate": ("Loads its template from another computer when opened", "high/medium"),
    "oleObject": ("Loads an object from another computer when opened", "high/medium"),
    "frame": ("Loads a frame from another computer when opened", "high/medium"),
    "subDocument": ("Loads a part of itself from another computer when opened", "high/medium"),
    "externalLinkPath": ("Links to a workbook on another computer", "low/medium"),
    "image": ("Loads a picture from another computer, which tells its sender", "low/medium"),
}
ODD_SCHEMES = re.compile(r"^(?:mhtml|ms-msdt|search-ms|ms-\w+|script|vbscript|javascript):", re.I)


class Package:
    def __init__(self, check: Check, archive: zipfile.ZipFile) -> None:
        self.check = check
        self.archive = archive
        self.left = MAX_TOTAL

    def read(self, part: zipfile.ZipInfo) -> bytes:
        if part.file_size > min(MAX_PART, self.left):
            self.check.result.incomplete(f"the part {part.filename[:100]} is too large to read")
            return b""
        try:
            with self.archive.open(part) as file:
                data = file.read(MAX_PART)
        except Exception:  # zipfile and its unpackers raise many kinds for damaged files
            self.check.result.incomplete(f"the part {part.filename[:100]} is damaged or locked")
            return b""
        self.left -= len(data)
        return data

    def place(self, part: zipfile.ZipInfo) -> dict[str, Any]:
        """Where the part lies in the file."""
        size = 30 + len(part.filename.encode()) + max(part.compress_size, 0)
        room = max(len(self.check.data) - part.header_offset, 1)
        return offset(max(min(part.header_offset, len(self.check.data) - 1), 0), min(size, room))


def check_zip(check: Check) -> None:
    try:
        archive = zipfile.ZipFile(BytesIO(check.data))
        parts = archive.infolist()
    except Exception:
        check.result.incomplete("the document is damaged and cannot be opened")
        return
    package = Package(check, archive)
    if len(parts) > MAX_PARTS:
        check.result.incomplete(f"only the first {MAX_PARTS} parts were read")
    names = {part.filename for part in parts}
    check.result.facts["parts"] = len(parts)
    macro_sheets: list[str] = []
    workbook = b""
    for part in parts[:MAX_PARTS]:
        name = part.filename
        where = package.place(part)
        if name.endswith(".rels"):
            _relations(check, package.read(part), where)
        elif re.search(r"vbaProject\.bin$", name, re.I) or name.lower().endswith("vba.bin"):
            _project(check, package.read(part), where)
        elif re.search(r"/embeddings/|^Object |/oleObject\d*\.bin$", name, re.I):
            _embedded(check, name, package.read(part), where)
        elif re.search(r"xl/macrosheets/[^/]+\.(?:xml|bin)$", name, re.I):
            macro_sheets.append(name.rpartition("/")[2])
            _formulas(check, name, package.read(part))
        elif re.search(r"xl/workbook\.(?:xml|bin)$", name, re.I):
            workbook = package.read(part)
        elif re.search(r"xl/externalLinks/[^/]+\.xml$", name, re.I):
            _dde_link(check, package.read(part), where)
        elif re.search(
            r"^word/(?:document|header|footer|footnotes|endnotes|comments)\d*\.xml$", name
        ):
            _text(check, name, package.read(part), where)
        elif re.search(r"ppt/slides/slide\d+\.xml$|xl/sharedStrings\.xml$", name, re.I):
            _lure(check, _plain(package.read(part)), where)
        elif name in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
            _properties(check, package.read(part))
        elif re.search(r"^Basic/.+\.xml$|^Scripts/", name):
            _basic(check, name, package.read(part), where)
        elif name == "content.xml":
            _open_document(check, package.read(part), where)
        elif not USUAL.search(name):
            _unusual(check, name, package.read(part), where)
    if macro_sheets:
        first = next(part for part in parts if part.filename.rpartition("/")[2] == macro_sheets[0])
        excel4(
            check,
            macro_sheets,
            package.place(first),
            hidden=bool(HIDDEN.search(workbook)),
            runs=bool(AUTO_NAME.search(workbook)),
        )
    if not names & {"[Content_Types].xml", "mimetype"}:
        check.result.incomplete("the document lacks its table of contents")


def _relations(check: Check, data: bytes, where: dict[str, Any]) -> None:
    for match in RELATION.finditer(data):
        found = {
            key.decode().lower(): html.unescape((double or single).decode("utf-8", "replace"))
            for key, double, single in VALUE.findall(match.group())
        }
        if found.get("targetmode", "").lower() != "external":
            continue
        target, kind = found.get("target", ""), found.get("type", "").rpartition("/")[2]
        remote = re.match(r"(?:https?|ftp|file)://(?!/)|\\\\|file:///\\\\", target, re.I)
        for sort, value in indicators(target):
            check.result.indicator(sort, value, f"link in the document ({kind})"[:200])
        if ODD_SCHEMES.match(target):
            check.add(
                f"Opens an address of the unusual kind {target.partition(':')[0]}:",
                "high/medium",
                where,
                "T1221",
                "T1203",
            )
        elif remote and kind in LOADED:
            claim, level = LOADED[kind]
            check.add(claim, level, where, "T1221")


def _project(check: Check, data: bytes, where: dict[str, Any]) -> None:
    try:
        with olefile.OleFileIO(data) as ole:
            found = list(vba.macros(ole))
    except Exception:
        found = []
    if not found:
        check.result.incomplete("the macros are damaged or stored in an unknown way")
    check.macros(found, where)


def _embedded(check: Check, name: str, data: bytes, where: dict[str, Any]) -> None:
    short = name.rpartition("/")[2]
    if data.startswith(OLE):
        try:
            with olefile.OleFileIO(data) as ole:
                if ole.exists("\x01Ole10Native") and (
                    item := native(ole.openstream("\x01Ole10Native").read())
                ):
                    check.embedded(item, where)
                    return
        except Exception:
            check.result.incomplete(f"the embedded object {short[:100]} is damaged")
    if data and not name.endswith((".xml", "/")):
        check.save(short, data)


def _unusual(check: Check, name: str, data: bytes, where: dict[str, Any]) -> None:
    if not data:
        return
    check.save(name, data)
    if data[:2] == b"MZ" and b"PE\x00\x00" in data[:4096]:
        check.add("Carries a Windows program", "high/medium", where, "T1027.009")


def _formulas(check: Check, name: str, data: bytes) -> None:
    lines = [
        f"{cell.decode()}: ={html.unescape(text.decode('utf-8', 'replace'))}"
        for cell, text in FORMULA.findall(data)
    ]
    if lines:
        sheet = name.rpartition("/")[2].removesuffix(".xml")
        check.save(f"{sheet}-formulas.txt", ("\n".join(lines) + "\n").encode("utf-8", "replace"))


def _dde_link(check: Check, data: bytes, where: dict[str, Any]) -> None:
    for match in DDE_LINK.finditer(data):
        text = html.unescape(match.group().decode("utf-8", "replace"))
        program = re.search(r"ddeService=\"([^\"]*)\"", text)
        topic = re.search(r"ddeTopic=\"([^\"]*)\"", text)
        if program and program[1].lower() not in ("excel", "word"):
            command = f"{program[1]} {topic[1] if topic else ''}"
            check.add(
                f"Asks Excel to run a command: {command[:200]}", "high/medium", where, "T1559.002"
            )
            check.save("field-command.cmd", command.encode("utf-8", "replace"), "decoded")


def _plain(data: bytes) -> str:
    text = re.sub(rb"</(?:w:p|a:p|si|text:p)>", b"\n", data)
    return html.unescape(re.sub(rb"<[^>]*>", b"", text).decode("utf-8", "replace"))


def _text(check: Check, name: str, data: bytes, where: dict[str, Any]) -> None:
    fields, current = [], ""
    for match in FIELD_PART.finditer(data):
        if match["end"] is None:
            piece = match["text"] if match["text"] is not None else match["simple"]
            current += html.unescape(piece.decode("utf-8", "replace"))
            if match["simple"] is None:
                continue
        fields.append(current)
        current = ""
    for text in [*fields, current]:
        if DDE.match(text):
            check.add(
                f"Asks Word to run a command: {text.strip()[:200]}",
                "high/medium",
                where,
                "T1559.002",
            )
            check.save("field-command.cmd", text.strip().encode("utf-8", "replace"), "decoded")
    if name == "word/document.xml":
        _lure(check, _plain(data), where)


def _lure(check: Check, text: str, where: dict[str, Any]) -> None:
    if match := LURE.search(text):
        check.add(
            f"Asks the reader to switch off a protection: {match.group()[:100]}",
            "medium/medium",
            where,
            "T1204.002",
        )


def _properties(check: Check, data: bytes) -> None:
    about = check.result.facts.setdefault("properties", {})
    for key, value in re.findall(
        rb"<(?:\w+:)?(title|creator|lastModifiedBy|created|Template|Company|initial-creator)\b[^>]*>"
        rb"([^<]{1,300})<",
        data,
    ):
        about[key.decode()] = html.unescape(value.decode("utf-8", "replace"))


def _basic(check: Check, name: str, data: bytes, where: dict[str, Any]) -> None:
    """Macros of LibreOffice, which lie in the document as text."""
    short = name.rpartition("/")[2].removesuffix(".xml")
    if name.startswith("Scripts/"):
        if not name.endswith("/"):
            check.save(name, data)
    elif short not in ("script-lb", "script-lc"):
        source = _plain(re.sub(rb"<!DOCTYPE[^>]*>", b"", data)).strip()
        if source:
            check.macros([vba.Macro(short, source)], where)


def _open_document(check: Check, data: bytes, where: dict[str, Any]) -> None:
    if re.search(rb"script:event-name=\"(?:dom:load|office:start-app)\"", data):
        check.add(
            "Macro runs by itself when the document opens",
            "medium/medium",
            where,
            "T1204.002",
        )
    for link in re.findall(
        rb"<draw:(?:object|plugin|floating-frame)\b[^>]*xlink:href=\"(\w+:[^\"]*)\"", data
    ):
        check.add(
            "Loads an object from another computer when opened", "high/medium", where, "T1221"
        )
        for kind, value in indicators(html.unescape(link.decode("utf-8", "replace"))):
            check.result.indicator(kind, value, "object in the document")
    _lure(check, _plain(data), where)

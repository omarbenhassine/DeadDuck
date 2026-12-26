"""Checks documents in the format Office used until 2003, and what other OLE files carry."""

import io
import re
import struct
import zlib
from typing import Any

import olefile
from deadduck_plugin import offset

from deadduck.plugins.office import vba
from deadduck.plugins.office.check import OLE, Check, unlock
from deadduck.plugins.office.package import Embedded, native

EQUATION = bytes.fromhex("02ce020000000000c000000000000046")
FIELD = re.compile(
    rb"\x13[ \x00]{0,20}(D\x00?D\x00?E\x00?(?:A\x00?U\x00?T\x00?O\x00?)?[ \x00]"
    rb"[^\x14\x15]{3,2000})",
    re.I,
)
BOUND_SHEET, FORMULA_NAME, FILE_PASS = 0x85, 0x18, 0x2F
AUTO_NAMES = {1: "Auto_Open", 2: "Auto_Close"}
MAX_SMALL = 50


def check_ole(check: Check) -> None:
    try:
        with olefile.OleFileIO(check.data) as ole:
            names = {"/".join(path).lower() for path in ole.listdir()}
            if "encryptedpackage" in names or _locked(ole):
                opened = unlock(check)
                if opened is not None:
                    check.save("unlocked.bin", opened, "decoded")
                return
            _document(check, ole)
    except Exception as error:
        # olefile raises many kinds of error for damaged files.
        check.result.incomplete(f"the document is damaged ({type(error).__name__})")


def _locked(ole: Any) -> bool:
    if ole.exists("WordDocument"):
        head = ole.openstream("WordDocument").read(12)
        return len(head) == 12 and bool(head[11] & 1)
    for name in ("Workbook", "Book"):
        if ole.exists(name):
            return any(kind == FILE_PASS for kind, _ in _records(ole.openstream(name).read(8192)))
    return bool(ole.exists("EncryptedSummary"))


def _document(check: Check, ole: Any) -> None:
    _properties(check, ole)
    found = list(vba.macros(ole))
    check.macros(found, check.find("VBA".encode("utf-16-le")))
    for number, path in enumerate(ole.listdir(), 1):
        name = path[-1].lower()
        if name == "\x01ole10native":
            if item := native(ole.openstream(path).read()):
                check.embedded(item, check.find(item.name.encode("cp1252", "replace")))
        elif name in ("package", "contents", "embeddedodf"):
            content = ole.openstream(path).read()
            if content[:2] in (b"PK", b"MZ"):
                check.save(f"object-{number}.bin", content)
        elif name == "equation native":
            check.add(
                "Uses Word's old equation editor, which attackers break into (CVE-2017-11882)",
                "medium/medium",
                check.find("Equation Native".encode("utf-16-le")),
                "T1203",
            )
    if EQUATION in check.data and not check.data.startswith(b"PK"):
        check.result.facts["equation_editor"] = True
    if ole.exists("WordDocument"):
        for match in FIELD.finditer(ole.openstream("WordDocument").read()):
            text = match[1].replace(b"\x00", b"").decode("latin-1").strip()
            check.add(
                f"Asks Word to run a command: {text[:200]}",
                "high/medium",
                check.find(match[1][:200]),
                "T1559.002",
            )
            check.save("field-command.cmd", text.encode(), "decoded")
    for name in ("Workbook", "Book"):
        if ole.exists(name):
            _workbook(check, ole.openstream(name).read())
            break
    if ole.exists("PowerPoint Document"):
        _slides(check, ole.openstream("PowerPoint Document").read())


def _properties(check: Check, ole: Any) -> None:
    try:
        about = ole.get_metadata()
    except Exception:
        return
    wanted = ("title", "author", "last_saved_by", "template", "company", "create_time")
    values = {name: getattr(about, name, None) for name in wanted}
    check.result.facts["properties"] = {
        name: (value.decode("cp1252", "replace") if isinstance(value, bytes) else str(value))[:300]
        for name, value in values.items()
        if value
    }


# Excel


def _records(data: bytes) -> Any:
    at = 0
    while at + 4 <= len(data):
        kind, size = struct.unpack_from("<HH", data, at)
        yield kind, data[at + 4 : at + 4 + size]
        at += 4 + size


def _workbook(check: Check, data: bytes) -> None:
    sheets, hidden, runs = [], False, False
    for kind, body in _records(data):
        if kind == BOUND_SHEET and len(body) > 8 and body[5] == 1:
            sheets.append(_sheet_name(body))
            hidden = hidden or bool(body[4] & 3)
        elif kind == FORMULA_NAME and len(body) > 15:
            built_in = int.from_bytes(body[:2], "little") & 0x20
            code = body[15] if body[14] == 0 else 0
            runs = runs or (bool(built_in) and code in AUTO_NAMES)
    excel4(check, sheets, check.find(b"Auto_Open"), hidden=hidden, runs=runs)


def _sheet_name(body: bytes) -> str:
    wide = len(body) > 7 and body[7] & 1
    return body[8 : 8 + body[6] * (2 if wide else 1)].decode(
        "utf-16-le" if wide else "latin-1", "replace"
    )


def excel4(
    check: Check, sheets: list[str], where: dict[str, Any], *, hidden: bool, runs: bool
) -> None:
    """Report macros in the old form that lives in the cells of a special sheet."""
    if not sheets:
        return
    check.result.facts["excel4_sheets"] = [name[:200] for name in sheets[:MAX_SMALL]]
    how = " that runs by itself" if runs else ""
    how += " on a hidden sheet" if hidden else ""
    check.add(
        f"Contains an Excel 4 macro{how}",
        "high/medium" if hidden or runs else "medium/medium",
        where,
        "T1059.005",
        "T1564",
    )
    check.result.incomplete("the formulas of Excel 4 macros are listed at most, never worked out")


# PowerPoint


def _slides(check: Check, data: bytes) -> None:
    """Embedded objects and macros are packed inside the presentation."""
    at = count = 0
    while (at := data.find(b"\x11\x10", at)) >= 0 and count < 200:
        start = at - 2
        at += 2
        if start < 0 or start + 12 > len(data):
            continue
        packed = data[start] >> 4 == 1 and data[start + 1] == 0
        size = int.from_bytes(data[start + 4 : start + 8], "little")
        body = data[start + 8 : start + 8 + size]
        if packed:
            try:
                body = zlib.decompressobj().decompress(body[4:], 64 * 1024 * 1024)
            except zlib.error:
                continue
        if not body.startswith(OLE):
            continue
        count += 1
        _slide_object(check, body, count)


def _slide_object(check: Check, body: bytes, number: int) -> None:
    where = offset(0, min(len(check.data), 512))
    try:
        with olefile.OleFileIO(io.BytesIO(body)) as inner:
            found = list(vba.macros(inner))
            item: Embedded | None = None
            if inner.exists("\x01Ole10Native"):
                item = native(inner.openstream("\x01Ole10Native").read())
    except Exception:
        check.result.incomplete("an object in the presentation is damaged")
        return
    if found:
        check.macros(found, where)
    elif item:
        check.embedded(item, where)
    else:
        check.save(f"object-{number}.ole", body)

"""Builds harmless documents that use the ways attackers make documents run something."""

import io
import struct
import zipfile

from tests.ole import Tree, ole

REMOTE = "http://bad.example.com/t.dotm"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
RELATION = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def squeeze(source: bytes) -> bytes:
    """Macro source in the compressed form, using plain letters and one repetition."""
    body = b""
    for at in range(0, len(source), 8):
        body += b"\x00" + source[at : at + 8]
    assert len(body) <= 4096
    return b"\x01" + struct.pack("<H", 0xB000 | (len(body) - 1)) + body


def macros(modules: dict[str, str], *, compiled: int = 10) -> Tree:
    def record(kind: int, value: bytes) -> bytes:
        return struct.pack("<HI", kind, len(value)) + value

    listed = record(0x03, struct.pack("<H", 1252)) + record(0x09, bytes(4)) + bytes(2)
    streams: dict[str, bytes | Tree] = {}
    for name, source in modules.items():
        listed += record(0x19, name.encode()) + record(0x1A, name.encode())
        listed += record(0x31, struct.pack("<I", compiled))
        streams[name] = b"\xcc" * compiled + (squeeze(source.encode()) if source else b"")
    return {"VBA": {"dir": squeeze(listed), **streams}}


def zipped(parts: dict[str, bytes | str]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts.items():
            archive.writestr(zipfile.ZipInfo(name), content)
    return data.getvalue()


def relation(kind: str, target: str, mode: str = "External") -> str:
    return (
        '<Relationships xmlns="r"><Relationship Id="r1" '
        f'Type="{RELATION}{kind}" Target="{target}" TargetMode="{mode}"/></Relationships>'
    )


def word(text: str = "Hello", **parts: bytes | str) -> bytes:
    """A Word document. Extra parts are named with __ for / and _ for a dot."""
    extra = {name.replace("__", "/").replace("_", "."): body for name, body in parts.items()}
    return zipped(
        {
            "[Content_Types].xml": f'<Types xmlns="{TYPES}"/>',
            "_rels/.rels": relation("officeDocument", "word/document.xml", "Internal"),
            "word/document.xml": f"<w:document><w:p><w:r>{text}</w:r></w:p></w:document>",
            "docProps/core.xml": "<x><dc:creator>Ann</dc:creator></x>",
            **extra,
        }
    )


def native(name: str, content: bytes) -> bytes:
    """A file as Windows stores it inside a document."""
    path = f"C:\\x\\{name}".encode() + b"\x00"
    body = b"\x02\x00" + name.encode() + b"\x00" + path + b"\x00\x00\x03\x00"
    body += struct.pack("<I", len(path)) + path + struct.pack("<I", len(content)) + content
    return struct.pack("<I", len(body)) + body


def old_object(kind: str, content: bytes) -> bytes:
    name = kind.encode() + b"\x00"
    return (
        struct.pack("<III", 0x501, 2, len(name))
        + name
        + bytes(8)
        + struct.pack("<I", len(content))
        + content
    )


def rtf(inner: str) -> bytes:
    return b"{\\rtf1\\ansi " + inner.encode() + b"}"


def onenote(name: str, content: bytes) -> bytes:
    head = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
    file = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    stored = file + struct.pack("<Q", len(content)) + bytes(12) + content + bytes(16)
    return head + bytes(100) + name.encode("utf-16-le") + bytes(4) + stored


def workbook(*sheets: tuple[str, int, int]) -> bytes:
    """An old Excel file with sheets given as name, visibility and kind."""
    records = struct.pack("<HH", 0x809, 0)
    for name, hidden, kind in sheets:
        body = bytes(4) + bytes([hidden, kind, len(name), 0]) + name.encode()
        records += struct.pack("<HH", 0x85, len(body)) + body
    return ole({"Workbook": records.ljust(5000, b"\x00")})

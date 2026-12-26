"""Small, harmless files for macOS."""

import gzip
import lzma
import plistlib
import struct
import zlib
from collections.abc import Mapping, Sequence

from tests.der import signature

PAGE = 0x4000


def _command(kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 8)
    return struct.pack("<II", kind, 8 + len(body)) + body


def _segment(name: str, start: int, size: int, rights: int, sections: bytes = b"") -> bytes:
    where = struct.pack("<QQQQ", 0x100000000 + start, max(size, PAGE), start, size)
    count = len(sections) // 80
    flags = struct.pack("<IIII", rights, rights, count, 0)
    return _command(0x19, name.encode().ljust(16, b"\x00") + where + flags + sections)


def signing(*names: str, team: str = "", rights: Mapping[str, object] | None = None) -> bytes:
    """What LC_CODE_SIGNATURE points to. Without names, it is a signature of nobody."""
    title = b"com.example.tool\x00" + team.encode() + b"\x00"
    group = 52 + 17 if team else 0
    head = (
        struct.pack(">IIIIIIII", 0x20200, 2, 0, 52, 0, 0, 0, 0)
        + bytes(8)
        + struct.pack(">I", group)
    )
    parts = [(0, 0xFADE0C02, head + title)]
    if rights:
        parts.append((5, 0xFADE7171, plistlib.dumps(dict(rights))))
    if names:
        parts.append((0x10000, 0xFADE0B01, signature(*names, apple=True)))
    listed, body = b"", b""
    for place, magic, content in parts:
        listed += struct.pack(">II", place, 12 + 8 * len(parts) + len(body))
        body += struct.pack(">II", magic, 8 + len(content)) + content
    return struct.pack(">III", 0xFADE0CC0, 12 + len(listed) + len(body), len(parts)) + listed + body


def program(
    content: bytes = b"",
    uses: Sequence[str] = ("_exit",),
    *,
    signed: bytes | None = None,
    writable: bool = False,
    library: str = "/usr/lib/libSystem.B.dylib",
) -> bytes:
    """An arm64 program that does nothing. ``content`` lies beside its code."""
    code = b"\x00\x00\x80\xd2\xc0\x03\x5f\xd6"  # return 0
    inside = code + b"\x00" + content
    start = 0x1000
    text = start + len(inside)
    text += -text % PAGE
    names, symbols = b"\x00", b""
    for name in uses:
        symbols += struct.pack("<IBBHQ", len(names), 1, 0, 0x100, 0)
        names += name.encode() + b"\x00"
    names += bytes(-(len(symbols) + len(names)) % 16)
    end = text + len(symbols) + len(names)
    mark = signing() if signed is None else signed
    section = b"__text".ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00")
    section += struct.pack(
        "<QQ8I", 0x100000000 + start, len(inside), start, 2, 0, 0, 0x80000400, 0, 0, 0
    )
    loaded = struct.pack("<IIII", 24, 2, 0x10000, 0x10000) + library.encode() + b"\x00"
    commands = [
        _segment("__TEXT", 0, text, 7 if writable else 5, section),
        _segment("__LINKEDIT", text, end + len(mark) - text, 1),
        _command(0x2, struct.pack("<IIII", text, len(uses), text + len(symbols), len(names))),
        _command(0xB, struct.pack("<18I", 0, 0, 0, 0, 0, len(uses), *[0] * 12)),
        _command(0xC, loaded),
        _command(0x32, struct.pack("<IIII", 1, 11 << 16, 14 << 16, 0)),
        _command(0x80000028, struct.pack("<QQ", start, 0)),
    ]
    if mark:
        commands.append(_command(0x1D, struct.pack("<II", end, len(mark))))
    body = b"".join(commands)
    head = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 0, 2, len(commands), len(body), 0x200085, 0)
    made = (head + body).ljust(start, b"\x00") + inside
    return made.ljust(text, b"\x00") + symbols + names + mark


def for_two(*programs: bytes) -> bytes:
    """One file with a program for each processor."""
    rows, body = b"", b""
    for number, item in enumerate(programs):
        start = PAGE + len(body)
        rows += struct.pack(">IIIII", 0x100000C if number else 0x1000007, 0, start, len(item), 14)
        body += item + bytes(-len(item) % PAGE)
    return (struct.pack(">II", 0xCAFEBABE, len(programs)) + rows).ljust(PAGE, b"\x00") + body


def cpio(files: Mapping[str, bytes]) -> bytes:
    made = b""
    for name, content in [*files.items(), ("TRAILER!!!", b"")]:
        title = name.encode() + b"\x00"
        head = "070707000000000001100755000000000000000001000000"
        head += f"{0:011o}{len(title):06o}{len(content):011o}"
        made += head.encode() + title + content
    return made


def pbzx(content: bytes, *, plain: bool = False) -> bytes:
    piece = content if plain else lzma.compress(content)
    size = 1 << 24
    return b"pbzx" + struct.pack(">Q", size) + struct.pack(">QQ", size, len(piece)) + piece


def installer(files: Mapping[str, bytes]) -> bytes:
    """A package as macOS installs it, which is an archive of the kind "xar"."""
    heap, rows = b"", ""
    for number, (name, content) in enumerate(files.items(), 1):
        rows += (
            f'<file id="{number}"><data><length>{len(content)}</length><offset>{len(heap)}</offset>'
            f'<size>{len(content)}</size><encoding style="application/octet-stream"/></data>'
            f"<type>file</type><name>{name}</name></file>"
        )
        heap += content
    text = f'<?xml version="1.0" encoding="UTF-8"?><xar><toc>{rows}</toc></xar>'.encode()
    packed = zlib.compress(text)
    return struct.pack(">4sHHQQI", b"xar!", 28, 1, len(packed), len(text), 0) + packed + heap


def package(script: str, files: Mapping[str, bytes]) -> bytes:
    """An installer that runs a script after it has put these files in place."""
    info = b'<pkg-info identifier="com.example" auth="root"><scripts>'
    info += b'<postinstall file="./postinstall"/></scripts></pkg-info>'
    return installer(
        {
            "PackageInfo": info,
            "Scripts": gzip.compress(cpio({"./postinstall": script.encode()}), mtime=0),
            "Payload": pbzx(cpio(files)),
        }
    )

import struct
import time

import pytest
from deadduck_text import indicators, not_in, strings

from deadduck.plugins.identify.filetype import decide
from tests.devices import uimage

PE_START = 0x80
PLIST, APPLESCRIPT = "macos/plist", "script/applescript"
MAIL = b"From: a\nSubject: b\nContent-Type: multipart/%s\n\nhi"
HTML = "web/html"
FORM = b'<form action="https://a.example/x"><input type="password"></form>'
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def windows(characteristics: int = 0x102, subsystem: int = 3) -> bytes:
    program = bytearray(512)
    program[:2] = b"MZ"
    struct.pack_into("<I", program, 60, PE_START)
    program[PE_START : PE_START + 4] = b"PE\x00\x00"
    struct.pack_into("<H", program, PE_START + 22, characteristics)
    struct.pack_into("<H", program, PE_START + 92, subsystem)
    return bytes(program)


def disk(state: bytes, kind: int) -> bytes:
    """The first sector of a disk with one partition."""
    row = state + bytes(3) + bytes([kind]) + bytes(3) + struct.pack("<II", 2048, 9000)
    return bytes(446) + row + bytes(48) + b"\x55\xaa"


@pytest.mark.parametrize(
    ("data", "guess", "group", "score", "kind"),
    [
        (b"", "empty", "inode", 1, "empty"),
        (windows(), "pebin", "executable", 1, "windows/exe"),
        (windows(0x2102), "txt", "text", 1, "windows/dll"),
        (windows(subsystem=1), "pebin", "executable", 1, "windows/driver"),
        (b"MZ" + bytes(100), "pebin", "executable", 1, "windows/dos-program"),
        (b"\x00\x01" * 200, "pebin", "executable", 0.99, "unknown"),
        (b"PK\x03\x04 word/document.xml", "docx", "document", 1, "document/docx"),
        (b"PK\x03\x04 nothing", "docx", "document", 1, "archive/zip"),
        (b"PK\x03\x04", "png", "image", 1, "archive/zip"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "msi", "archive", 1, "windows/msi"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "txt", "text", 1, "document/ole"),
        (OLE + "WordDocument".encode("utf-16-le"), "xls", "document", 1, "document/doc"),
        (OLE + "WordDocumentWorkbook".encode("utf-16-le"), "xls", "document", 1, "document/xls"),
        (b"Received: a\n b\nFrom: c\nSubject: d\n\nhi", "txt", "text", 1, "email/eml"),
        (b"Dear all,\nFrom: c\nSubject: d\n\nhi", "txt", "text", 1, "text/plain"),
        (b"Hello\n\n> Subject: Test\n> From: c", "eml", "text", 1, "text/plain"),
        (b"\nX-Mail: a\n\nhi", "eml", "text", 1, "email/eml"),
        (b"From ann Mon Apr 2\nSubject: d\n\nhi", "eml", "text", 1, "email/eml"),
        (b"<!DOCTYPE html><p>let x = 1", "txt", "text", 1, "web/html"),
        (FORM, "txt", "text", 0.39, "web/html"),
        (b"Hello&nbsp;Ann, Q&A,<br>see <b>below</b>" + FORM, "txt", "text", 1, "web/html"),
        (b"<!-- a --> <div dir=ltr>hi</div><script>var a = 1</script>", "txt", "text", 1, HTML),
        (b"<b>hi</b>", "twig", "code", 0.77, "web/html"),
        (b'<a href="http://a.example">b</a>', "erb", "code", 0.55, "web/html"),
        (b"Dear (all); see\n<a class=x href=y>this</a>", "txt", "text", 1, "web/html"),
        (b"<note><to>a</to></note>", "txt", "text", 1, "text/plain"),
        (b"if 1 <b then 2", "txt", "text", 1, "text/plain"),
        (b"select a where a <b and c = 1", "sql", "code", 1, "code/sql"),
        (b'write-host "<p>hi</p>"', "txt", "text", 1, "script/powershell"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "x", "x", 1, "java/class"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "x", "x", 1, "macos/macho"),
        (bytes(0x8001) + b"CD001", "iso", "archive", 1, "archive/iso"),
        (b"hello there, this is a note", "txt", "text", 1, "text/plain"),
        (b"powershell -enc SQBFAFgA", "txt", "text", 1, "script/batch"),
        (b"IEX (New-Object Net.WebClient)", "txt", "text", 1, "script/powershell"),
        ("IEX $a".encode("utf-16"), "txt", "text", 1, "script/powershell"),
        (b'Set s = CreateObject("WScript.Shell")', "txt", "text", 1, "script/vbscript"),
        (b"// x\nvar s = WScript.CreateObject('a')", "txt", "text", 1, "script/javascript"),
        (b"s = new ActiveXObject('WScript.Shell')", "txt", "text", 1, "script/javascript"),
        (b"Const a = 1\nWScript.Echo a", "txt", "text", 1, "script/vbscript"),
        (MAIL % b"mixed", "mht", "code", 1, "email/eml"),
        (MAIL % b"related", "mht", "code", 1, "web/mht"),
        (b"var a = 1; eval(a)", "txt", "text", 0.3, "script/javascript"),
        (b"@echo off\r\ncopy a b", "txt", "text", 1, "script/batch"),
        (b"<html><HTA:APPLICATION id=x>", "html", "code", 1, "script/hta"),
        (b"<html><body>eval(1)</body>", "html", "code", 1, "web/html"),
        (b"BZh9" + bytes(600) + b"koly" + bytes(508), "bzip", "archive", 1, "macos/dmg"),
        (b"MZ" + bytes(600) + b"koly" + bytes(508), "x", "x", 1, "windows/dos-program"),
        (bytes(600) + b"conectix" + bytes(504), "x", "x", 1, "archive/vhd"),
        (disk(b"\x80", 7), "x", "x", 1, "archive/disk-image"),
        (disk(b"\x20", 7), "x", "x", 0, "unknown"),
        (disk(b"\x80", 0), "x", "x", 0, "unknown"),
        (b"ANDROID!" + bytes(50), "x", "x", 1, "firmware/image"),
        (b"\x07maker\x00" + uimage(b"kernel"), "x", "x", 0, "firmware/image"),
        (b"\x07maker\x00" + uimage(b"kernel"), "x", "x", 1, "firmware/image"),
        (b"MZ" + bytes(98) + uimage(b"kernel"), "x", "x", 1, "windows/dos-program"),
        (b"bplist00\xd0", "x", "x", 1, "macos/plist"),
        (b'<?xml version="1.0"?>\n<!DOCTYPE plist PUBLIC "a">\n<plist>', "xml", "code", 1, PLIST),
        (b"<!-- a -->\n<plist version='1.0'>", "txt", "text", 1, PLIST),
        (b"<a><plist></a>", "txt", "text", 1, "text/plain"),
        (b"<?xml version='1.0'?><pkg-info>", "xml", "code", 1, "macos/installer-steps"),
        (b"pbzx\x00\x00", "x", "x", 1, "archive/pbzx"),
        (b"070707000000", "txt", "text", 1, "archive/cpio"),
        (b"FasdUAS 1.101.10", "x", "x", 1, APPLESCRIPT),
        (b"#!/usr/bin/osascript\nbeep", "txt", "text", 1, APPLESCRIPT),
        (b'tell application "Finder" to quit', "txt", "text", 1, APPLESCRIPT),
        (b"#include <a.h>", "c", "code", 0.9, "code/c"),
        (b"\x00\x01\x02\x03" * 9, "javascript", "code", 0.3, "unknown"),
        (b"\x00\x01\x02\x03" * 9, "../Weird Name", "??", 0.9, "data/..weirdname"),
    ],
)
def test_types(data: bytes, guess: str, group: str, score: float, kind: str) -> None:
    assert decide(data, data, guess, group, score) == kind


@pytest.mark.parametrize("piece", [b"<!--a-->", b"<!--", b"&", b"<a ", b"<form ", b"&a", b"a "])
def test_no_text_takes_long_to_recognise(piece: bytes) -> None:
    data = piece * (64 * 1024 // len(piece))
    start = time.monotonic()
    decide(data, data, "txt", "text", 1)
    assert time.monotonic() - start < 5


def test_strings_have_offsets_in_file_order() -> None:
    data = b"\x00\x01short\x00readable\x01" + "wide text".encode("utf-16-le") + b"\x00\xfflast one"
    found = list(strings(data))
    assert [(encoding, text) for _, encoding, text in found] == [
        ("ascii", "readable"),
        ("utf-16", "wide text"),
        ("ascii", "last one"),
    ]
    for start, encoding, text in found:
        assert data[start:].startswith(text.encode("ascii" if encoding == "ascii" else "utf-16-le"))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("get http://evil.test/a.exe now", [("url", "http://evil.test/a.exe")]),
        ("(https://a.example.com/x).", [("url", "https://a.example.com/x")]),
        ("connect 203.0.113.7:443", [("ip", "203.0.113.7")]),
        ("version 1.0.0.0 or 999.1.1.1 or 127.0.0.1", []),
        ("mail bad.guy@example.com", [("email", "bad.guy@example.com")]),
        ("host c2.example.com", [("domain", "c2.example.com")]),
        ("System.IO.File and kernel32.dll", []),
        ("http://www.w3.org/2000/svg http://ocsp.digicert.com", []),
        (r"C:\Users\Public\x.exe", [("path", r"C:\Users\Public\x.exe")]),
        (r"%APPDATA%\up.js", [("path", r"%APPDATA%\up.js")]),
        (
            r"HKCU\Software\Acme\Run",
            [("registry-key", r"HKCU\Software\Acme\Run")],
        ),
    ],
)
def test_indicators(text: str, expected: list[tuple[str, str]]) -> None:
    assert list(indicators(text)) == expected


def test_text_that_is_in_the_file_was_not_hidden() -> None:
    data = b"...Services\\EventLog\\..." + "Application name".encode("utf-16-le")
    joined = ("SYSTEM\\Services\\EventLog\\x", 1)
    wide = ("My Application name", 2)
    short = ("0A2B", 3)
    hidden = ("http://hidden.example.com", 4)
    assert not_in(data, [joined, wide, short, hidden]) == [hidden]

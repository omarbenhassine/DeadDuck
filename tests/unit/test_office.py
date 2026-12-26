import io
import random
from pathlib import Path

import msoffcrypto
import pytest

from deadduck.plugins.office import check as office_check
from deadduck.plugins.office import main as office
from deadduck.plugins.office import vba
from tests import documents
from tests.documents import REMOTE, macros, native, old_object, relation, rtf, word
from tests.findings import same, severities
from tests.ole import ole

DOWNLOADER = (
    'Attribute VB_Name = "Module1"\r\nSub Document_Open()\r\n'
    'Set x = CreateObject("MSXML2.XMLHTTP")\r\nShell "calc"\r\nEnd Sub\r\n'
)


class Bench:
    """Runs the plugin on a file without a container."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.folder = folder
        self._monkeypatch = monkeypatch
        self.result: office_check.Check | None = None

    def run(self, data: bytes, kind: str = "document/docx") -> dict[str, str]:
        (self.folder / "sample").write_bytes(data)
        checks: list[office_check.Check] = []

        def make(content: bytes) -> office_check.Check:
            checks.append(office_check.Check(content))
            return checks[-1]

        asked = {"type": kind, "options": {}, "limits": {"output_mb": 10, "files": 100}}
        patch = self._monkeypatch.setattr
        patch("deadduck_plugin.FILES", self.folder / "files")
        patch("deadduck_plugin.RESULT", self.folder / "result")
        patch(office, "SAMPLE", self.folder / "sample")
        patch(office, "request", lambda: asked)
        patch(office_check, "request", lambda: asked)
        patch(office, "Check", make)
        office.main()
        self.result = checks[0]
        return severities(checks[0].result)


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch)


def test_macro_compression() -> None:
    # The examples from Microsoft's description, MS-OVBA 3.2.
    plain = bytes.fromhex("0119b000616263646566676800696a6b6c6d6e6f70007172737475762e")
    assert vba.expand(plain) == b"abcdefghijklmnopqrstuv."
    repeated = bytes.fromhex(
        "012fb00023616161626364658266007061676869"
        "6a013808616b6c00306d6e6f700671027004107273747576107778797a003c"
    )
    assert vba.expand(repeated) == (b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa")
    assert vba.expand(bytes.fromhex("0103b002614500")) == b"a" * 73


VBA = ole(macros({"Module1": DOWNLOADER}))


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (word(), {}),
        (word(word___rels__document_xml_rels=relation("hyperlink", "https://example.com/")), {}),
        (word(word__media__image1_png=b"\x89PNG"), {}),
        (
            word(word__vbaProject_bin=VBA),
            {
                "Contains macros": "info",
                "runs by itself (Document_Open)": "medium",
                "downloads something and can start": "high",
            },
        ),
        (
            word(word__vbaProject_bin=ole(macros({"M": "Sub Hi()\r\nMsgBox 1\r\nEnd Sub\r\n"}))),
            {"Contains macros": "info"},
        ),
        (
            word(word__vbaProject_bin=ole(macros({"M": ""}, compiled=5000))),
            {"Contains macros": "info", "macro M was removed": "high"},
        ),
        (
            word(word___rels__settings_xml_rels=relation("attachedTemplate", REMOTE)),
            {"template from another computer": "high"},
        ),
        (
            word(word___rels__settings_xml_rels=relation("attachedTemplate", "file:///C:/n.dotm")),
            {},
        ),
        (
            word(word___rels__document_xml_rels=relation("oleObject", f"mhtml:{REMOTE}!x")),
            {"unusual kind mhtml": "high"},
        ),
        (
            word(
                "<w:instrText>DDE</w:instrText><w:instrText>AUTO c:\\cmd.exe</w:instrText>"
                '<w:fldChar w:fldCharType="separate"/>'
            ),
            {"run a command: DDEAUTO c:\\cmd.exe": "high"},
        ),
        (word("Please click Enable Content to view"), {"switch off a protection": "medium"}),
        (
            word(word__embeddings__oleObject1_bin=ole({"\x01Ole10Native": native("a.js", b"x")})),
            {"runs when the reader clicks it: a.js": "high"},
        ),
        (
            word(word__embeddings__oleObject1_bin=ole({"\x01Ole10Native": native("a.txt", b"x")})),
            {},
        ),
        (word(word__data_bin=b"MZ" + bytes(60) + b"PE\x00\x00"), {"Windows program": "high"}),
    ],
)
def test_new_documents(bench: Bench, data: bytes, expected: dict[str, str]) -> None:
    same(bench.run(data), expected)


@pytest.mark.parametrize(
    ("data", "kind", "expected"),
    [
        (ole({"WordDocument": bytes(5000)}), "document/doc", {}),
        (
            ole({"WordDocument": bytes(5000), "Macros": macros({"Module1": DOWNLOADER})}),
            "document/doc",
            {"Contains macros": "info", "by itself": "medium", "downloads something": "high"},
        ),
        (
            ole({"WordDocument": bytes(5000) + b"\x13 DDEAUTO c:\\cmd.exe /c calc \x14x\x15"}),
            "document/doc",
            {"run a command": "high"},
        ),
        (documents.workbook(("Sheet1", 0, 0)), "document/xls", {}),
        (documents.workbook(("M", 0, 1)), "document/xls", {"Excel 4 macro": "medium"}),
        (documents.workbook(("M", 2, 1)), "document/xls", {"Excel 4 macro on a hidden": "high"}),
        (rtf("hello"), "document/rtf", {}),
        (b"{\\rtvpn hello}", "document/rtf", {"never writes": "medium"}),
        (rtf("{\\*\\template http://bad.example.com/a}"), "document/rtf", {"template": "high"}),
        (rtf("{\\*\\template C:\\\\Normal.dot}"), "document/rtf", {}),
        (
            rtf("{\\field{\\*\\fldinst{ DDEAUTO c:\\\\\\\\cmd.exe }}}"),
            "document/rtf",
            {"run a command": "high"},
        ),
        (
            rtf(
                "{\\object\\objupdate{\\*\\objdata "
                + old_object("Equation.3", b"x" * 9).hex()
                + "}}"
            ),
            "document/rtf",
            {"equation editor": "high", "by itself, without a click": "medium"},
        ),
        (
            rtf("{\\*\\objdata " + old_object("Package", native("a.exe", b"MZ")[4:]).hex() + "}"),
            "document/rtf",
            {"clicks it: a.exe": "high"},
        ),
        (documents.onenote("plan.docx", b"PK\x03\x04"), "document/onenote", {}),
        (documents.onenote("open me.hta", b"<x>"), "document/onenote", {"open me.hta": "high"}),
    ],
)
def test_other_documents(bench: Bench, data: bytes, kind: str, expected: dict[str, str]) -> None:
    same(bench.run(data, kind), expected)


def test_junk_between_digits_is_seen_through(bench: Bench) -> None:
    digits = old_object("Package", native("a.exe", b"MZ")[4:]).hex()
    odd = "".join(f"{pair}{{\\par}}\r\n" for pair in digits)
    found = bench.run(rtf("{\\*\\objdata " + odd + "}"), "document/rtf")
    same(found, {"junk between its digits": "high", "a.exe": "high"})


def test_locked_documents(bench: Bench) -> None:
    def locked(password: str) -> bytes:
        file = msoffcrypto.OfficeFile(io.BytesIO(word()))
        output = io.BytesIO()
        file.encrypt(password, output)
        return output.getvalue()

    same(bench.run(locked("VelvetSweatshop")), {"Excel tries by itself": "high"})
    assert (bench.folder / "files/000000").read_bytes() == word()
    same(bench.run(locked("other")), {})
    assert bench.result
    assert "password-protected, and no password fits" in str(bench.result.result._incomplete)


def test_damaged_documents_are_answered(bench: Bench) -> None:
    noise = random.Random(4)  # noqa: S311
    samples = [
        (word(word__vbaProject_bin=VBA), "document/docx"),
        (ole({"WordDocument": bytes(500), "Macros": macros({"M": DOWNLOADER})}), "document/doc"),
        (
            rtf("{\\*\\objdata " + old_object("Package", native("a", b"MZ")).hex() + "}"),
            "document/rtf",
        ),
        (documents.onenote("a.hta", b"abc" * 20), "document/onenote"),
    ]
    for good, kind in samples:
        for _ in range(150):
            damaged = bytearray(good)
            for _ in range(10):
                damaged[noise.randrange(len(damaged))] = noise.randrange(256)
            bench.run(bytes(damaged), kind)
        for size in range(0, len(good), len(good) // 20):
            bench.run(good[:size], kind)

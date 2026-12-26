import zlib
from pathlib import Path

import pytest

from deadduck.plugins.pdf.filters import UnreadableError, undo
from deadduck.plugins.pdf.locks import rc4
from deadduck.plugins.pdf.syntax import Dict, Name, Reader, Ref
from tests.bench import Bench
from tests.findings import same
from tests.pdfs import LOCKED, packed, pdf

KIND = "document/pdf"
PAGE = "<</Type/Page/MediaBox[0 0 600 800]>>"


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "pdf")


def test_values() -> None:
    source = rb"<</A(x\)(y)\101\n)/B<4 14>/C[1 -2.5 3 0 R/N]/D<</E true>> % note" + b"\n/F null>>"
    found = Reader(source).value()
    assert found.items == {
        "A": b"x)(y)A\n",
        "B": b"A@",
        "C": [1, -2.5, Ref(3), "N"],
        "D": Dict({"E": True}),
        "F": None,
    }


def test_names_written_in_code() -> None:
    found = Reader(b"<</#4aS 1/A#20b 2>>").value()
    assert found.items == {"JS": 1, "A b": 2}
    assert found.odd == ["JS"], "a space has to be written in code, a letter does not"


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("FlateDecode", zlib.compress(b"hello hello")),
        ("Fl", b"\r\n" + zlib.compress(b"hello hello")),
        ("ASCIIHexDecode", b"68 65 6c6c6f20 68656c6c6f>junk"),
        ("ASCII85Decode", b"BOu!rD]j7BEbo7~>"),
        ("RunLengthDecode", b"\x01he\xffl\x06o hello\x80"),
        ("LZWDecode", bytes.fromhex("801a0ca6c361bc81028100")),
    ],
)
def test_encodings(name: str, data: bytes) -> None:
    assert undo(data, Dict({"Filter": Name(name)}))[:5] == b"hello"


def test_encodings_on_top_of_each_other() -> None:
    about = Dict({"Filter": [Name("AHx"), Name("Fl")]})
    assert undo(zlib.compress(b"twice").hex().encode(), about) == b"twice"
    with pytest.raises(UnreadableError):
        undo(b"x", Dict({"Filter": Name("Own")}))


def test_rc4_with_unusual_keys_matches_the_library() -> None:
    # A key said twice is the same key, and the library knows the double length.
    assert rc4(b"sixlet", b"data" * 9) == rc4(b"sixlet" * 4, b"data" * 9)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (pdf("<</Type/Catalog>>", PAGE), {}),
        (
            pdf("<</OpenAction 2 0 R>>", "<</S/JavaScript/JS(app.alert(1))>>"),
            {"Runs code by itself when opened": "medium"},
        ),
        (
            pdf("<</AA<</C<</S/JavaScript/JS(sum())>>>>>>"),
            {"Runs code when a page or field is used": "low"},
        ),
        (
            pdf("<</OpenAction<</S/#4aavaScript/#4a#53(x())>>>>"),
            {"Hides the word /JS": "high", "Runs code by itself": "medium"},
        ),
        (
            pdf("<</S/Launch/Win<</F(cmd.exe)/P(/c calc)>>>>"),
            {"Starts a program: cmd.exe /c calc": "high"},
        ),
        (pdf("<</S/Launch/F(chapter2.pdf)>>"), {"opens another file": "low"}),
        (pdf("<</S/URI/URI(https://example.com)>>", "<</S/URI/URI(mailto:a@b.com)>>"), {}),
        (
            pdf("<</S/URI/URI(https://bad.example/a/invoice.exe?id=1)>>"),
            {"Links to a program": "medium"},
        ),
        (
            pdf("<</S/URI/URI(search-ms:query=x)>>", "<</S/URI/URI(file:///C:/a.txt)>>"),
            {"unusual kind search-ms": "medium"},
        ),
        (
            pdf(r"<</S/GoToE/F(\\\\203.0.113.5\\s\\a.pdf)>>"),
            {"Opens a file on another computer": "high"},
        ),
        (
            pdf("<</S/SubmitForm/F<</F(https://bad.example/p.php)>>>>"),
            {"Sends what the reader enters": "medium"},
        ),
        (
            pdf(PAGE, "<</Rect[10 10 590 700]/A<</S/URI/URI(https://bad.example/)>>>>"),
            {"one large link": "medium"},
        ),
        (
            pdf(PAGE, "<</Rect[10 10 90 30]/A<</S/URI/URI(https://good.example/)>>>>"),
            {},
        ),
        (pdf(PAGE, end=b"MZ" + bytes(range(1, 250)) * 9), {"other data after its end": "medium"}),
        (
            pdf("<</EF<</F 2 0 R>>/F(invoice.pdf.js)>>", ("/Type/EmbeddedFile", b"x()")),
            {"runs when opened: invoice.pdf.js": "high", "harmless-looking ending": "high"},
        ),
        (
            pdf("<</EF<</F 2 0 R>>/F(data.xml)>>", ("/Type/EmbeddedFile", b"<a/>")),
            {},
        ),
    ],
)
def test_what_is_found(bench: Bench, data: bytes, expected: dict[str, str]) -> None:
    same(bench.run(data, KIND).findings, expected)


def test_code_comes_out_as_files(bench: Bench) -> None:
    long = b"this.exportDataObject({cName: 'a', nLaunch: 2});"
    form = b"<template><script contentType='application/x-javascript'>xfa.x()</script></template>"
    report = bench.run(
        pdf(
            packed(10, "<</S/JavaScript/JS 2 0 R>>", "<</XFA[(template)3 0 R]>>"),
            ("/Filter/FlateDecode", zlib.compress(long)),
            ("", form),
        ),
        KIND,
    )
    assert set(report.files.values()) == {long, b"xfa.x()"}
    same(report.findings, {"opens an attached file": "high"})


@pytest.mark.parametrize("version", [3, 4, 6])
def test_locked_files(bench: Bench, version: int) -> None:
    options = {"passwords": ["wrong", "Blue-7"]}
    report = bench.run(LOCKED[version], KIND, options)
    assert report.files == {"script-1.js": b"app.alert('locked');"}
    assert not report.missed


def test_missing_password_is_said(bench: Bench) -> None:
    assert "password-protected" in bench.run(LOCKED[6], KIND).missed


def test_a_wrong_length_does_not_hide_anything(bench: Bench) -> None:
    data = pdf("<</S/JavaScript/JS 2 0 R>>", ("", b"hidden()"))
    for length in (b"/Length 2", b"/Length 99999", b"/Lengthy 8"):
        report = bench.run(data.replace(b"/Length 8", length), KIND)
        assert report.files == {"script-1.js": b"hidden()"}


def test_damaged_files_are_answered(bench: Bench) -> None:
    script = "<</OpenAction<</S/JavaScript/JS 2 0 R>>>>"
    good = pdf(script, ("/Filter/FlateDecode", zlib.compress(b"x()" * 99)), packed(9, PAGE, script))
    bench.damage([(good, KIND), *((data, KIND) for data in LOCKED.values())])
    assert "damaged" in bench.run(b"%PDF-1.7 nothing", KIND).missed

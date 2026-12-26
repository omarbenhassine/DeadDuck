import random

import pytest

from deadduck.plugins.shortcut.lnk import read
from deadduck.plugins.shortcut.main import Check
from tests.findings import same, severities
from tests.shortcuts import shortcut

POWERSHELL = r"C:\Windows\System32\powershell.exe"


def target(data: bytes) -> str:
    link = read(data)
    assert link.damage == ""
    assert link.end == len(data)
    assert link.target
    return link.target.value


def test_every_way_to_name_the_target() -> None:
    assert target(shortcut(r"C:\Program Files\A long name.exe")) == (
        r"C:\Program Files\A long name.exe"
    )
    assert target(shortcut(local=POWERSHELL)) == POWERSHELL
    assert target(shortcut(share=r"\\files.example.test\a")) == r"\\files.example.test\a"
    assert target(shortcut(relative_path=r"..\a.exe")) == r"..\a.exe"
    # Windows follows the environment block, whatever the rest says.
    assert target(shortcut(r"C:\a.pdf", environment="%ComSpec%")) == "%ComSpec%"


def test_texts_point_to_their_place_in_the_file() -> None:
    data = shortcut(POWERSHELL, arguments="-c dir", icon="a.ico", description="Invoice")
    link = read(data)
    for name, value in (("arguments", "-c dir"), ("icon", "a.ico"), ("description", "Invoice")):
        text = link.texts[name]
        assert text.value == value
        assert data[text.start :][: text.length].decode("utf-16-le") == value


def test_where_it_was_made() -> None:
    link = read(shortcut(POWERSHELL, machine="desk-7"))
    assert (link.machine, link.network_card) == ("desk-7", "02:00:00:00:00:01")
    assert link.times == {"created": "2024-01-17T21:20:00+00:00"}


def claims(data: bytes, monkeypatch: pytest.MonkeyPatch, *, web: bool = False) -> dict[str, str]:
    monkeypatch.setattr(
        "deadduck.plugins.shortcut.main.request", lambda: {"limits": {"output_mb": 1}}
    )
    check = Check(data)
    monkeypatch.setattr(check.result, "new_file", lambda name: _Nowhere())
    if web:
        check.internet_shortcut()
    else:
        check.shortcut()
    return severities(check.result)


class _Nowhere:
    def write_text(self, *_: object, **__: object) -> None: ...
    def write_bytes(self, _: bytes) -> None: ...


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (shortcut(r"C:\Program Files\App\app.exe", arguments="--new", icon="app.exe"), {}),
        (shortcut(r"C:\Users\me\report.docx"), {}),
        (shortcut(share=r"\\server\team\plan.docx"), {}),
        (shortcut(POWERSHELL), {}),
        (
            shortcut(r"C:\Windows\System32\cmd.exe", arguments="/k vcvars64.bat"),
            {"runs a command with cmd": "medium"},
        ),
        (
            shortcut(environment="%windir%\\explorer.exe", arguments=r"C:\Data"),
            {"runs a command with explorer": "low"},
        ),
        (
            shortcut(POWERSHELL, arguments=" " * 300 + "-c dir", window=7),
            {"runs a command with": "medium", "300 blank": "high", "minimised": "medium"},
        ),
        (
            shortcut(POWERSHELL, arguments="-c dir #" + "x" * 300),
            {"runs a command with": "medium", "shows only 260": "medium"},
        ),
        (
            shortcut(POWERSHELL, arguments="-c dir", icon=r"C:\a\AcroRd32.exe,2"),
            {"runs a command with": "medium", "icon of a document": "high"},
        ),
        (
            shortcut(POWERSHELL, arguments="-c gc *.lnk"),
            {"runs a command with": "medium", "reads a shortcut file": "high"},
        ),
        (
            shortcut(r"C:\a.exe", icon=r"\\203.0.113.5\s\a.ico"),
            {"Loads its icon from another": "medium"},
        ),
        (shortcut(share=r"\\bad.example.com@80\x\a.exe"), {"folder on a web server": "high"}),
        (shortcut(share=r"\\server\tools\a.exe"), {"from another computer": "medium"}),
        (shortcut(r"C:\a.exe") + b"MZ" * 1000, {"2,000 bytes of other data": "high"}),
        (shortcut(r"C:\a.exe") + bytes(1000), {}),
    ],
)
def test_shortcuts(data: bytes, expected: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    same(claims(data, monkeypatch), expected)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("URL=https://example.com/", {}),
        ("URL=https://example.com/\nIconFile=https://example.com/favicon.ico", {}),
        (r"URL=file:///C:/notes.txt", {}),
        ("URL=file://203.0.113.5/s/a.url", {"folder on a web server": "high"}),
        ("URL=mhtml:http://bad.example.com!x-usc:http://a", {"unusual kind mhtml": "high"}),
        (r"IconFile=\\203.0.113.5\i\a.ico", {"Loads its icon": "medium"}),
        (r"WorkingDirectory=\\bad.example.com@80\x", {"programs load from there": "high"}),
    ],
)
def test_internet_shortcuts(
    text: str, expected: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    same(claims(f"[InternetShortcut]\n{text}\n".encode(), monkeypatch, web=True), expected)


def test_damaged_shortcuts_are_answered() -> None:
    noise = random.Random(1)  # noqa: S311
    good = shortcut(POWERSHELL, local="C:\\a", environment="%x%", machine="m", arguments="a" * 40)
    for size in range(0, len(good), 7):
        read(good[:size])
    for _ in range(3000):
        damaged = bytearray(good)
        for _ in range(8):
            damaged[noise.randrange(len(damaged))] = noise.randrange(256)
        read(bytes(damaged))

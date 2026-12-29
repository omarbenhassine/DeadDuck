"""The identification plugin on one file of each kind, all of them made here. Needs Docker."""

import bz2
import gzip
import hashlib
import io
import lzma
import tarfile
import zipfile

import pytest

from deadduck.core.model import Indicator, Outcome
from deadduck.plugins.identify.tlsh import tlsh
from tests import messages
from tests.documents import onenote, rtf, word, workbook
from tests.installers import MSI

from .conftest import Workshop

pytestmark = pytest.mark.isolation

POWERSHELL = b"""$client = New-Object System.Net.WebClient
$path = Join-Path $env:TEMP 'note.txt'
$client.DownloadFile('http://files.example.test/note.txt', $path)
Write-Host "saved to $path"
"""


def zipped(*names: str) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name in names:
            archive.writestr(name, "content of " + name)
    return output.getvalue()


def tarred() -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        archive.addfile(tarfile.TarInfo("empty.txt"))
    return output.getvalue()


FILES = {
    "empty": b"",
    "unknown": bytes(range(256)) * 20,
    "text/plain": b"Meeting notes for Tuesday. Bring the printed agenda and a pen.\n" * 5,
    "archive/zip": zipped("a.txt", "b.txt"),
    "archive/tar": tarred(),
    "archive/gzip": gzip.compress(b"hello"),
    "archive/bzip2": bz2.compress(b"hello"),
    "archive/xz": lzma.compress(b"hello"),
    "script/powershell": POWERSHELL,
    "script/batch": b"@echo off\r\nset A=1\r\n"
    b"if exist %TEMP%\\x del %TEMP%\\x\r\ngoto end\r\n:end\r\n",
    "script/vbscript": b'Dim shell\r\nSet shell = CreateObject("WScript.Shell")\r\n'
    b'shell.Run "calc"\r\n',
    "script/javascript": b"var parts = ['a', 'b'];\nfunction join(x) { return x.join(''); }\n"
    b"console.log(join(parts));\n",
    "script/hta": b'<html><head><HTA:APPLICATION ID="x"><script language="VBScript">\nMsgBox 1\n'
    b"</script></head><body></body></html>",
    "email/eml": messages.eml(),
    "email/msg": messages.msg("Plan", "hello", {}),
    "windows/msi": MSI,
    "web/svg": b'<?xml version="1.0"?>\n<!-- made by hand -->\n<svg xmlns="http://www.w3.org/2000/svg"/>',
    "web/html": b"<html><body>Hello</body></html>",
    "document/docx": word(),
    "document/rtf": rtf("Hello"),
    "document/onenote": onenote("a.txt", b"text"),
    "document/xls": workbook(("Sheet1", 0, 0)),
    "document/pdf": b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n",
}

FORM = (
    b'<form action="https://login.example.net/x" method="post"><input name="user">'
    b'<input type="password" name="word"><button>Sign in</button></form>'
)
# What email programs send as HTML, without the tags that begin a page.
BODIES = [
    FORM,
    b"<p>Your mailbox is full.</p>" + FORM,
    b"Dear user,<br>your mailbox is full.<br>" + FORM,
    b"<p>Lorem ipsum dolor sit amet, your account.</p>\n" * 60 + FORM,
    b'<div dir="ltr">Hi Ann,<div><br></div><div>see you</div></div>',
    b'Hello, <a href="http://a.example/x">click here</a> now',
    b'<a href="http://a.example/x">https://b.example</a>',
    b'<img src="http://a.example/p.gif">',
    b"<b>hi</b>",
    b"<style>.a{color:red}</style><p>hello</p>",
]


def test_identify_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("identify", POWERSHELL, None)
    assert analysis.type == "script/powershell"
    facts = analysis.run.facts
    assert facts["hashes"]["sha256"] == hashlib.sha256(POWERSHELL).hexdigest()
    assert facts["hashes"]["md5"] == hashlib.md5(POWERSHELL).hexdigest()  # noqa: S324
    assert facts["tlsh"] == tlsh(POWERSHELL) != ""
    assert 4 < facts["entropy"] < 5.5
    url = Indicator("url", "http://files.example.test/note.txt", "text at offset 0x51")
    assert url in analysis.run.indicators
    for start, _, value in facts["strings"]["first"]:
        assert POWERSHELL[start:].startswith(value.encode())


def test_every_kind_is_recognised(workshop: Workshop) -> None:
    found = {}
    for expected, data in FILES.items():
        analysis = workshop.run("identify", data, None)
        assert analysis.run.outcome is Outcome.OK, (expected, analysis.run.message)
        assert analysis.run.facts["size"] == len(data)
        found[expected] = analysis.type
    assert found == {kind: kind for kind in FILES}


def test_the_body_of_an_email_is_a_page(workshop: Workshop) -> None:
    found = {body: workshop.run("identify", body, None).type for body in BODIES}
    assert found == dict.fromkeys(BODIES, "web/html")


def test_large_text_stays_within_the_limits(workshop: Workshop) -> None:
    data = b"".join(
        b"line %d of a very long log on host%d.example.com\n" % (i, i) for i in range(10**6)
    )
    run = workshop.run("identify", data, None).run
    assert run.outcome is Outcome.INCOMPLETE, run.message
    assert "only the first 1000 possible indicators" in run.message
    assert run.facts["strings"]["count"] == 10**6

"""The script plugin on harmless scripts that use attackers' tricks. Needs Docker."""

import base64

import pytest

from deadduck.core.analyse import Analysis
from deadduck.core.model import How, Outcome
from tests.programs import program

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def contents(workshop: Workshop, analysis: Analysis) -> dict[str, bytes]:
    assert all(child.how is How.DECODED for child in analysis.children)
    return {
        child.name: b"".join(workshop.store.read(child.artefact.sha256))
        for child in analysis.children
    }


def claims(analysis: Analysis) -> set[str]:
    return {finding.claim for finding in analysis.run.findings}


def test_powershell_keeps_the_contract(workshop: Workshop) -> None:
    hidden = "Write-Output 'hello from the hidden part'".encode("utf-16-le")
    encoded = base64.b64encode(hidden)
    sample = b"powershell -w hidden -enc " + encoded + b"\r\n$x = 'I'+'EX'\r\n"
    analysis = workshop.check("script", sample, "script/powershell")
    files = contents(workshop, analysis)
    assert files["decoded-1.txt"] == hidden
    assert b"$x = 'IEX'" in files["readable.ps1"]
    [finding] = [f for f in analysis.run.findings if f.claim == "Hides text as base64"]
    [evidence] = finding.evidence
    assert sample[evidence.start :][: evidence.length or 0] == encoded
    assert "Hides its window" in claims(analysis)


@pytest.mark.parametrize(
    ("kind", "script", "ending"),
    [
        ("script/javascript", b"var a = '\\x57Script' + '.Shell'; new ActiveXObject(a);", "js"),
        ("script/vbscript", b'Set s = CreateObject("WScr" & Chr(105) & "pt.Shell")', "vbs"),
        ("script/batch", b"set q=WScript.Shell\r\nec^ho %q%\r\n", "bat"),
    ],
)
def test_other_languages(workshop: Workshop, kind: str, script: bytes, ending: str) -> None:
    analysis = workshop.run("script", script, kind)
    assert b"WScript.Shell" in contents(workshop, analysis)[f"readable.{ending}"]


def test_scripts_inside_a_page_are_taken_out(workshop: Workshop) -> None:
    page = (
        b"<html><HTA:APPLICATION><script language='VBScript'>MsgBox 1</script>"
        b"<SCRIPT>alert(2)</SCRIPT></html>"
    )
    analysis = workshop.run("script", page, "script/hta")
    assert contents(workshop, analysis) == {"script.vbs": b"MsgBox 1", "script.js": b"alert(2)"}


def test_program_hidden_as_numbers(workshop: Workshop) -> None:
    inner = program()
    script = b"$b = [byte[]](" + ",".join(f"0x{byte:02x}" for byte in inner).encode() + b")"
    analysis = workshop.run("script", script, "script/powershell")
    assert contents(workshop, analysis) == {"decoded-1.exe": inner}
    assert "Hides a Windows program as a list of numbers" in claims(analysis)


def test_ordinary_script_is_not_accused(workshop: Workshop) -> None:
    script = b"param($Name = 'World')\nWrite-Host \"Hello, $Name\"\nGet-ChildItem | Sort Length\n"
    analysis = workshop.run("script", script, "script/powershell")
    assert (analysis.run.findings, analysis.children) == ((), ())


def test_encoded_script_format_is_reported_as_unread(workshop: Workshop) -> None:
    analysis = workshop.run("script", b"#@~^EAAAAA==abcdefgh==^#~@", "script/encoded")
    assert analysis.run.outcome is Outcome.INCOMPLETE
    assert "not decoded yet" in analysis.run.message

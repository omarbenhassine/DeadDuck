import random
import struct
from pathlib import Path

import pytest

from deadduck.plugins.email import eml, msg
from deadduck.plugins.email.links import links
from deadduck.plugins.email.main import Check, domain, passwords
from deadduck.plugins.email.message import Message
from tests import messages
from tests.findings import same, severities


def parts(message: Message) -> dict[str, bytes]:
    return {item.name: item.content for item in message.attachments}


def test_a_message_with_everything() -> None:
    inner = messages.eml("inner text", files={"b.txt": b"deep"})
    data = messages.eml(
        "hello",
        html="<p>hello</p>",
        files={"a b.pdf": b"%PDF", "winmail.dat": messages.tnef("list.xls", b"cells")},
        Subject="Rechnung für März",
    )
    data = data.replace(b"\nMIME-Version", b"\nReceived: from x\n by y\nMIME-Version", 1)
    message = eml.read(data)
    assert message.subject == "Rechnung für März"
    assert (message.sender_name, message.sender) == ("Ann", "ann@example.com")
    assert message.recipients == ["bob@example.org"]
    assert message.text.strip() == "hello"
    assert [html.strip() for html in message.html] == [b"<p>hello</p>"]
    assert parts(message) == {"a b.pdf": b"%PDF", "list.xls": b"cells"}
    assert message.all("received") == ["from x by y"]
    assert message.damage == []

    forwarded = (
        b"From: a@example.com\nContent-Type: multipart/mixed; boundary=B\n\n"
        b"--B\nContent-Type: message/rfc822\n\n" + inner + b"\n--B--\n"
    )
    [(name, content)] = parts(eml.read(forwarded)).items()
    assert name == "message-2.eml"
    assert parts(eml.read(content)) == {"b.txt": b"deep"}


def test_a_cut_message_says_so() -> None:
    data = messages.eml(files={"a.bin": bytes(3000)})
    assert eml.read(data[: len(data) // 2]).damage == ["the message is cut off or damaged"]


def test_text_without_headers_does_not_come_out_again() -> None:
    message = eml.read(b"\nHello\n\n> Subject: Test\n")
    assert message.damage == ["the message has no headers"]
    assert (message.text, message.html, message.attachments) == ("", [], [])


def test_a_saved_web_page_gives_its_parts() -> None:
    page = (
        b"From: <Saved by Blink>\nSubject: Login\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/related; type="text/html"; boundary="B"\n\n'
        b"--B\nContent-Type: text/html\nContent-Location: https://a.example/\n\n"
        b"<form action=http://b.example><input type=password></form>\n--B--\n"
    )
    message = eml.read(page)
    assert [b"password" in html for html in message.html] == [True]
    assert message.damage == []


def test_outlook_message_with_another_inside() -> None:
    inner = messages.msg_tree("Inner", "deep text", {"deep.js": b"code"})
    data = messages.msg("Plan für März", "hello", {"a.pdf": b"%PDF" * 2000, "inner": inner})
    message = msg.read(data)
    assert (message.subject, message.sender) == ("Plan für März", "ann@example.com")
    assert parts(message) == {"a.pdf": b"%PDF" * 2000, "deep.js": b"code"}
    assert "deep text" in message.text
    assert message.damage == []
    assert msg.read(data[:2000]).damage


def test_outlook_text_compression() -> None:
    # The two examples from Microsoft's description, MS-OXRTFCP.
    simple = bytes.fromhex(
        "2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c0900206277"
        "05b06c647d0a800fa0"
    )
    assert msg.unpack_rtf(simple) == b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n"
    repeating = bytes.fromhex("1a0000001c0000004c5a4675e2d44b51410004205758595a0d6e7d010eb0")
    assert msg.unpack_rtf(repeating) == b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}"


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("Password: Winter2026!", ["Winter2026!"]),
        ("the password for the archive is 4471.", ["4471"]),
        ('Das Passwort ist "Hallo-1"', ["Hallo-1"]),
        ("Your password expires soon. Password reset here.", []),
        ("Contraseña: abc123", ["abc123"]),
    ],
)
def test_passwords(text: str, found: list[str]) -> None:
    assert passwords(text) == found


def test_owner_of_a_domain() -> None:
    assert domain("a@mail.example.com") == domain("b@example.com") == "example.com"
    assert domain("a@x.example.co.uk") == "example.co.uk"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (messages.eml(files={"plan.pdf": b"%PDF"}), {}),
        (
            messages.eml(From='"it@bank.example" <x@bad.example.com>'),
            {"Shows the sender as it@bank.example": "high"},
        ),
        (messages.eml(From='"ann@example.com" <ann@mail.example.com>'), {}),
        (messages.eml(Reply_To="x@other.example"), {"Replies go to another": "low"}),
        (
            messages.eml(Authentication_Results="mx; spf=fail; dmarc=fail"),
            {"(DMARC, SPF failed)": "medium"},
        ),
        (messages.eml(Authentication_Results="mx; dmarc=pass"), {"confirmed": "info"}),
        (
            messages.eml("Password: Ab12", files={"scan.pdf.js": b"x"}),
            {
                "harmless-looking ending": "high",
                "Attaches a .js file": "medium",
                "gives a password for what it carries: Ab12": "medium",
            },
        ),
        (messages.eml("Password: Ab12"), {}),
        (
            messages.eml(html='<a href="http://bad.example.net/a">www.mybank.com</a>'),
            {"A link shows www.mybank.com, but leads to bad.example.net": "medium"},
        ),
        (messages.eml(html='<a href="http://mail.mybank.com/a">mybank.com</a>'), {}),
        (messages.eml(html='<a href="http://bad.example.net/a">Sign in here</a>'), {}),
    ],
)
def test_findings(
    data: bytes, expected: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("deadduck_plugin.FILES", tmp_path)
    monkeypatch.setattr(
        "deadduck.plugins.email.main.request",
        lambda: {"limits": {"output_mb": 1, "files": 10}},
    )
    check = Check(data, eml.read(data))
    check.run()
    same(severities(check.result), expected)


def test_links_with_what_they_show() -> None:
    page = (
        b"<a href=http://a.example.com/x>  Click <b>here</b>\n now</a>"
        b"<a href='mailto:a@b.com'>c</a>"
        b'<a href="https://b.example.com/"><img alt="Logo"></a><a name=x>d</a><a href="#top">e</a>'
        b"<A HREF='https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2Fc.com%2Fa&d=1'>"
        b"f</A><a href='https://urldefense.com/v3/__https://d.com/a__;!!x!y$'>g</a>"
        b"<a href='https://urldefense.proofpoint.com/v2/url?u=http-3A__e.com_a&d=x'>h"
    )
    assert links(page) == [
        ("Click here now", "http://a.example.com/x"),
        ("Logo", "https://b.example.com/"),
        ("f", "http://c.com/a"),
        ("g", "https://d.com/a"),
        ("h", "http://e.com/a"),
    ]


def test_what_the_server_said_about_the_sender(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    said = "mx.example.org; spf=pass (dkim=fail is no answer) smtp.from=a; dkim=none; DMARC=Fail"
    data = messages.eml(Authentication_Results=said)
    monkeypatch.setattr("deadduck_plugin.FILES", tmp_path)
    monkeypatch.setattr(
        "deadduck.plugins.email.main.request",
        lambda: {"limits": {"output_mb": 1, "files": 10}},
    )
    check = Check(data, eml.read(data))
    check.run()
    assert check.result.facts["sender_checks"] == {"spf": "pass", "dkim": "none", "dmarc": "fail"}


def test_damaged_messages_are_answered() -> None:
    noise = random.Random(3)  # noqa: S311
    samples = [
        (eml.read, messages.eml("x", html="<p>y", files={"ü.bin": b"\x00\x01" * 50})),
        (msg.read, messages.msg("a", "b", {"c": b"d", "e": messages.msg_tree("f", "g", {})})),
    ]
    for read, good in samples:
        for _ in range(300):
            damaged = bytearray(good)
            for _ in range(10):
                damaged[noise.randrange(len(damaged))] = noise.randrange(256)
            read(bytes(damaged))
    for _ in range(300):
        body = noise.randbytes(200)
        assert len(msg.unpack_rtf(struct.pack("<II4sI", 0, 5000, b"LZFu", 0) + body)) <= 5100

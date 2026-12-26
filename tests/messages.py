"""Builds harmless e-mail messages for the tests."""

import struct
from email.message import EmailMessage

from tests.ole import Tree, ole


def eml(
    text: str = "See the attached file.\n",
    *,
    html: str = "",
    files: dict[str, bytes] | None = None,
    **headers: str,
) -> bytes:
    message = EmailMessage()
    given = {"From": "Ann <ann@example.com>", "To": "bob@example.org", "Subject": "Plan"}
    for name, value in (given | {k.replace("_", "-"): v for k, v in headers.items()}).items():
        message[name] = value
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    for name, content in (files or {}).items():
        message.add_attachment(
            content, maintype="application", subtype="octet-stream", filename=name
        )
    return message.as_bytes()


def msg_tree(subject: str, text: str, files: dict[str, bytes | Tree]) -> Tree:
    def wide(kind: str, value: str) -> dict[str, bytes]:
        return {f"__substg1.0_{kind}001F": value.encode("utf-16-le")}

    tree: dict[str, bytes | Tree] = {
        "__properties_version1.0": bytes(32),
        **wide("0037", subject),
        **wide("0C1A", "Ann"),
        **wide("5D01", "ann@example.com"),
        **wide("1000", text),
    }
    for number, (name, content) in enumerate(files.items()):
        kind = "0102" if isinstance(content, bytes) else "000D"
        tree[f"__attach_version1.0_#{number:08X}"] = {
            "__properties_version1.0": bytes(8),
            **wide("3707", name),
            f"__substg1.0_3701{kind}": content,
        }
    return tree


def msg(subject: str, text: str, files: dict[str, bytes | Tree]) -> bytes:
    return ole(msg_tree(subject, text, files))


def tnef(name: str, content: bytes) -> bytes:
    def part(level: int, kind: int, value: bytes) -> bytes:
        return struct.pack("<BII", level, kind, len(value)) + value + bytes(2)

    return (
        b"\x78\x9f\x3e\x22\x01\x00"
        + part(1, 0x00089006, bytes(4))
        + part(2, 0x00069002, bytes(14))
        + part(2, 0x00018010, name.encode() + b"\x00")
        + part(2, 0x0006800F, content)
    )

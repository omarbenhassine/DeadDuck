"""Takes attachments out of winmail.dat, the format Outlook sometimes wraps them in."""

import struct

from deadduck.plugins.email.message import Attachment

TNEF = b"\x78\x9f\x3e\x22"
RENDERING, TITLE, CONTENT = 0x00069002, 0x00018010, 0x0006800F


def unpack(data: bytes) -> tuple[list[Attachment], bool]:
    """The attachments, and whether the file is damaged."""
    found: list[Attachment] = []
    name, content = "", b""
    at = 6
    while at < len(data):
        if at + 9 > len(data):
            return _add(found, name, content), True
        kind, length = struct.unpack_from("<II", data, at + 1)
        value = data[at + 9 : at + 9 + length]
        if kind == RENDERING:  # where each attachment begins
            _add(found, name, content)
            name, content = "", b""
        elif kind == TITLE:
            name = value.rstrip(b"\x00").decode("cp1252", "replace")
        elif kind == CONTENT:
            content = value
        at += 9 + length + 2
    return _add(found, name, content), at > len(data)


def _add(found: list[Attachment], name: str, content: bytes) -> list[Attachment]:
    if content:
        found.append(Attachment(name or f"attachment-{len(found) + 1}.bin", content))
    return found

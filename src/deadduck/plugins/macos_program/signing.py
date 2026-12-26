"""Reads what the signature of a macOS program says. It does not check whether that is true."""

import plistlib
import struct
from dataclasses import dataclass, field

from deadduck_der import certificates, subject

BLOCK = 0xFADE0CC0
DIRECTORY, RIGHTS, SIGNATURE = 0xFADE0C02, 0xFADE7171, 0xFADE0B01


@dataclass
class Signing:
    name: str = ""  # what the program calls itself
    team: str = ""
    signers: list[str] = field(default_factory=list)
    rights: dict[str, object] = field(default_factory=dict)
    names_nobody: bool = True


def read(data: bytes) -> Signing | None:
    """``data`` is the part of the program that LC_CODE_SIGNATURE points to."""
    if len(data) < 12:
        return None
    magic, _, count = struct.unpack_from(">III", data)
    if magic != BLOCK:
        return None
    found = Signing()
    for number in range(min(count, 50)):
        if 12 + 8 * number + 8 > len(data):
            break
        at = struct.unpack_from(">I", data, 12 + 8 * number + 4)[0]
        if at + 8 > len(data):
            continue
        kind, size = struct.unpack_from(">II", data, at)
        content = data[at : at + size]
        if kind == DIRECTORY and not found.name and len(content) >= 48:
            _directory(content, found)
        elif kind == SIGNATURE:
            held = certificates(content[8:])
            found.signers = [name for item in held if (name := subject(item))]
        elif kind == RIGHTS:
            try:
                rights = plistlib.loads(content[8:])
            except Exception:  # it is as hostile as the rest of the file
                rights = None
            if isinstance(rights, dict):
                found.rights = {str(key)[:200]: value for key, value in rights.items()}
    found.names_nobody = not found.signers
    return found


def _directory(content: bytes, found: Signing) -> None:
    version = struct.unpack_from(">I", content, 8)[0]
    name = struct.unpack_from(">I", content, 20)[0]
    found.name = _text(content, name)
    if version >= 0x20200 and len(content) >= 52:
        team = struct.unpack_from(">I", content, 48)[0]
        found.team = _text(content, team) if team else ""


def _text(content: bytes, at: int) -> str:
    end = content.find(b"\x00", at)
    return content[at:end].decode("utf-8", "replace")[:200] if 0 < at < end else ""

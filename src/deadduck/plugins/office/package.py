"""Reads files that were embedded in a document as an "object"."""

import re
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class Embedded:
    name: str
    content: bytes


def native(data: bytes) -> Embedded | None:
    """The file in an "Ole10Native" stream, which Windows opens on a double click."""
    if len(data) < 12:
        return None
    # The size in front is sometimes missing.
    at = 6 if data[4:6] == b"\x02\x00" else 2 if data[:2] == b"\x02\x00" else 0
    if not at:
        size = int.from_bytes(data[:4], "little")
        body = data[4 : 4 + size]
        return Embedded("(no name)", body) if body else None
    label, at = _text(data, at)
    path, at = _text(data, at)
    if at + 8 > len(data):
        return None
    at += 4  # unknown, and how long the next text is
    length = int.from_bytes(data[at : at + 4], "little")
    at += 4 + length
    if at + 4 > len(data):
        return None
    size = int.from_bytes(data[at : at + 4], "little")
    content = data[at + 4 : at + 4 + size]
    name = re.split(r"[\\/]", label or path)[-1] or "(no name)"
    return Embedded(name, content) if content else None


def _text(data: bytes, at: int) -> tuple[str, int]:
    end = data.find(b"\x00", at, at + 1024)
    if end < 0:
        return "", len(data)
    return data[at:end].decode("cp1252", "replace"), end + 1


@dataclass(frozen=True)
class OldObject:
    """An object in the format of OLE 1, which RTF files use."""

    kind: str
    content: bytes
    link: str = ""


def old_object(data: bytes) -> OldObject | None:
    try:
        _, form = struct.unpack_from("<II", data, 0)
        kind, at = _counted(data, 8)
        topic, at = _counted(data, at)
        _, at = _counted(data, at)
        if form == 1:
            return OldObject(kind, b"", topic)
        (size,) = struct.unpack_from("<I", data, at)
    except struct.error:
        return None
    return OldObject(kind, data[at + 4 : at + 4 + size]) if kind else None


def _counted(data: bytes, at: int) -> tuple[str, int]:
    (length,) = struct.unpack_from("<I", data, at)
    if length > 4096:
        raise struct.error
    return data[at + 4 : at + 4 + length].rstrip(b"\x00").decode("cp1252", "replace"), (
        at + 4 + length
    )

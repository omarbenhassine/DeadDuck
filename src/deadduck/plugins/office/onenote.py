"""Takes attached files out of OneNote sections (MS-ONESTORE)."""

import re
from collections.abc import Iterator

FILE = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
NAMES = re.compile(rb"(?:[\x20-\x7e]\x00){2,200}\.\x00(?:[A-Za-z0-9]\x00){2,5}(?=\x00\x00)")


def files(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Where each stored file starts, and its contents."""
    at = 0
    while (at := data.find(FILE, at)) >= 0:
        size = int.from_bytes(data[at + 16 : at + 24], "little")
        start = at + 36
        if 0 < size <= len(data) - start:
            yield start, data[start : start + size]
            at = start + size
        else:
            at += 16


def names(data: bytes) -> list[tuple[int, str]]:
    """File names in the section, each once, with where they first appear."""
    found: dict[str, int] = {}
    for match in NAMES.finditer(data):
        found.setdefault(match.group().decode("utf-16-le"), match.start())
    return [(start, name) for name, start in found.items()]

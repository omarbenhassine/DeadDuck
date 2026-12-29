"""The text around a piece of evidence, for people who do not read bytes.

Only the way that letters are stored is recognised here. Nothing of a sample is interpreted.
"""

import codecs
from dataclasses import dataclass

AROUND = 300  # bytes to look at on each side


@dataclass(frozen=True)
class Excerpt:
    before: str
    marked: str
    after: str


def excerpt(data: bytes, start: int, length: int) -> Excerpt | None:
    """The marked bytes of ``data`` with the lines around them, or None if they are no text."""
    before, marked, after = data[:start], data[start : start + length], data[start + length :]
    if not marked:
        return None
    if found := _wide(before, marked, after):
        return found
    if any(map(_odd, marked)):
        return None
    # What surrounds the text of a program is no text. There, only the marked part is shown.
    left, right = _text_end(before), _text_start(after)
    line = left.rpartition(b"\n")[2]
    kind = "utf-8" if _is_utf8(line + marked) else "cp1252"
    return Excerpt(*(_decoded(part, kind) for part in (line, marked, _lines(right))))


def _text_end(data: bytes) -> bytes:
    at = max((at for at, byte in enumerate(data) if _odd(byte)), default=-1)
    return data[at + 1 :]


def _text_start(data: bytes) -> bytes:
    return data[: next((at for at, byte in enumerate(data) if _odd(byte)), len(data))]


def _odd(byte: int) -> bool:
    return byte < 9 or 13 < byte < 32


def _lines(after: bytes) -> bytes:
    """The rest of the line, and the lines that continue it, as in the headers of an email."""
    end = after.find(b"\n")
    while end >= 0 and after[end + 1 : end + 2] in (b" ", b"\t"):
        end = after.find(b"\n", end + 1)
    return after if end < 0 else after[:end]


def _is_utf8(data: bytes) -> bool:
    try:
        # A letter may be cut off at either end.
        codecs.getincrementaldecoder("utf-8")().decode(data.lstrip(bytes(range(0x80, 0xC0))))
    except UnicodeDecodeError:
        return False
    return True


def _wide(before: bytes, marked: bytes, after: bytes) -> Excerpt | None:
    """Text in letters of two bytes, as Windows stores it. It can begin at any place."""
    if len(marked) < 8 or len(marked) % 2:
        return None
    for kind, empty in (("utf-16-le", 1), ("utf-16-be", 0)):
        zeros = marked[empty::2].count(0)
        if zeros <= len(marked) * 0.3 or marked[1 - empty :: 2].count(0) > len(marked) * 0.05:
            continue

        def plain(pair: bytes, empty: int = empty) -> bool:
            return len(pair) == 2 and pair[empty] == 0 and 32 <= pair[1 - empty] < 127

        start = len(before)
        while plain(before[start - 2 : start] if start >= 2 else b""):
            start -= 2
        end = 0
        while plain(after[end : end + 2]):
            end += 2
        return Excerpt(
            *(part.decode(kind, "replace") for part in (before[start:], marked, after[:end]))
        )
    return None


def _decoded(data: bytes, kind: str) -> str:
    return data.decode(kind, "replace").replace("\r\n", "\n").removesuffix("\r")

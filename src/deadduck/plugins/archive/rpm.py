"""Reads the scripts that an RPM package runs. 7-Zip gives only the files to install."""

import struct
from collections.abc import Iterator

LEAD = 96  # bytes in front of the first header
HEADER = b"\x8e\xad\xe8\x01"
MAX_ENTRIES = 5000
TRIGGERS = 1065  # a list of texts
SCRIPTS = {
    1023: "before-install",
    1024: "after-install",
    1025: "before-removal",
    1026: "after-removal",
    1079: "verify",
    1151: "before-transaction",
    1152: "after-transaction",
}


def scripts(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Each script with a name. Raises ValueError if the package is damaged."""
    try:
        end = _header(data, LEAD)[2]
        entries, texts, _ = _header(data, end + -end % 8)
    except struct.error:
        raise ValueError("its headers are cut off") from None
    for tag, start, count in entries:
        if tag in SCRIPTS:
            yield SCRIPTS[tag], _text(data, texts + start)
        elif tag == TRIGGERS:
            at = texts + start
            for number in range(min(count, 100)):
                script = _text(data, at)
                at += len(script) + 1
                yield f"trigger-{number + 1}", script


def _header(data: bytes, at: int) -> tuple[list[tuple[int, int, int]], int, int]:
    """The entries of a header, where its texts are, and where it ends."""
    if data[at : at + 4] != HEADER:
        raise ValueError("a header is missing")
    many, size = struct.unpack_from(">II", data, at + 8)
    if many > MAX_ENTRIES:
        raise ValueError("a header is too large")
    rows = (struct.unpack_from(">IIII", data, at + 16 + 16 * number) for number in range(many))
    entries = [(tag, start, count) for tag, _, start, count in rows]
    texts = at + 16 + 16 * many
    return entries, texts, texts + size


def _text(data: bytes, at: int) -> bytes:
    end = data.find(b"\x00", at)
    return data[at:end] if end >= 0 else b""

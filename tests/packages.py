"""Small Linux packages that install nothing."""

import struct
from collections.abc import Mapping, Sequence


def rpm(texts: Mapping[int, Sequence[str]]) -> bytes:
    """An RPM package with these entries in its header, and no files."""
    entries, store = b"", b""
    for tag, values in texts.items():
        kind = 6 if len(values) == 1 else 8
        entries += struct.pack(">IIII", tag, kind, len(store), len(values))
        store += b"".join(value.encode() + b"\x00" for value in values)
    start = b"\x8e\xad\xe8\x01" + bytes(4)
    signature = start + struct.pack(">II", 1, 5) + struct.pack(">IIII", 1000, 6, 0, 1) + b"sign\x00"
    signature += bytes(-len(signature) % 8)
    header = start + struct.pack(">II", len(texts), len(store)) + entries + store
    return (b"\xed\xab\xee\xdb\x03\x00").ljust(96, b"\x00") + signature + header

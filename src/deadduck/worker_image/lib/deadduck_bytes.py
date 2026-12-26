"""What kind of file some bytes are, and how dense they are."""

import math
import struct
from collections import Counter

EMBEDDED = [
    (b"MZ", "exe"),
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"MSCF\x00\x00\x00\x00", "cab"),
    (b"\x1f\x8b\x08", "gz"),
    (b"%PDF-", "pdf"),
    (b"\xd0\xcf\x11\xe0", "ole"),
]


def embedded_kind(content: bytes) -> str | None:
    if content[:2] == b"MZ" and b"PE\x00\x00" not in content[:4096]:
        return None
    return next((kind for start, kind in EMBEDDED if content.startswith(start)), None)


def entropy(content: bytes) -> float:
    if not content:
        return 0.0
    shares = [count / len(content) for count in Counter(content).values()]
    return round(abs(sum(share * math.log2(share) for share in shares)), 2)


def is_dotnet(data: bytes) -> bool:
    """Whether a Windows program says that it is written for .NET."""
    try:
        start = struct.unpack_from("<I", data, 60)[0]
        wide = struct.unpack_from("<H", data, start + 24)[0] == 0x20B
        address, size = struct.unpack_from("<II", data, start + 24 + (112 if wide else 96) + 14 * 8)
    except struct.error:
        return False
    return data[:2] == b"MZ" and bool(address and size)

"""Small, harmless Linux programs."""

import base64
import gzip
import struct

# Built from tests/fixtures/linux/replaces.c
REPLACES_READDIR = gzip.decompress(
    base64.b64decode(
        """
H4sIAAAAAAAC/+1Yz2sTQRR+O41t/EE3SIu9tMnBgAodY9pIECzFapuDiD/oWbfZTVNIsmEzEXOpXhWF/Ake/RM8evR/8CKC
0N4CohQPrjub98zu0E1Eiqf5YPfL5O333sybtwtvnt+5u8kMAwhTsAajEcA68vtM9L8yzAR3E2bDZ09BMj6yOAP6kbrp4Dqa
HY6PluKcMeJMOjZBN4A4p5FTeL3DeaicgziT7tFXYf+L7kGgm4a/B6X3IcZLWl/aiDOlh+FFeTXQJ6XdePnp5rj4pyNziEL6
OR/sdp/F5wmeY9n2ngd2o9NrjhIwE5mThF96tRjc86+Du5ldh2/m0s+6NBx+8X2/1pdjP/80sNbM7G0I7ZU3JVlSh5+DJyhM
CmNLw9a9bbmuD6mwXjU0NDQ0NDQ0NDQ0NMbj+y/fDftSbFaohy1jn0O92wDtZ3BsIp9FXvjTNw9xkB31Y1H7HIz6I4kLyBX2
f9ZL/aOKNsbf2ti4kbu0vdNtiW7u2gpf4YXl691wWNwvrvLCKi9eRgMA79Q7whPWDvDdVpfXrU4duN1ryVYwZOEB95yGxdsN
AfLGO04VuHCeBUPPtS1hAXfqj2ue1XSAt1zhhJ7antt2PNELvVjNvUCz64qhl6rbbDotcTL5kPv3w/ddSj/VAfFFiO9jWtHP
ow+m1AlxJVIXRkRP9bCINqbUHbF5TB8eRR7PM24pdUS8EJn/uWPiX4mcFUg8YXHOJZxPEF9V9C9YnDMT9GVFT+cL/QS9uv41
/K+I47cszukEPfEm/qb8q+c6KlR/9/FdTtLnJuiruPYp5f2kc5+B8l1JK/lr4PzV786BOT4+cRf1BfU5DLA8IX9GwtlLCfX7
E/bvN+zwasZ4FAAA
"""
    )
)


def program(content: bytes = b"", *, writable: bool = False, extra: bytes = b"") -> bytes:
    """An x86-64 program that ends at once. ``content`` lies beside its code."""
    code = b"\x6a\x3c\x58\x31\xff\x0f\x05"  # exit(0)
    base, size = 0x400000, 120 + len(code) + 1 + len(content)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, base + 120, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, 7 if writable else 5, 0, base, base, size, size, 4096)
    return header + segment + code + b"\x00" + content + extra

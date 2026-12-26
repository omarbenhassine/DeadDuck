"""Reads certificates and signatures, which are written in DER.

Nothing here checks a signature. It says what is written there.
"""

from collections.abc import Iterator

NAMES = {
    b"\x55\x04\x03": "CN",
    b"\x55\x04\x06": "C",
    b"\x55\x04\x07": "L",
    b"\x55\x04\x08": "ST",
    b"\x55\x04\x0a": "O",
    b"\x55\x04\x0b": "OU",
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01": "E",
}
OBJECT, FIRST = 0x06, 0xA0


MAX_DEPTH = 20


def parts(data: bytes) -> Iterator[tuple[int, bytes, int]]:
    """The values that follow each other: tag, contents, and where the next one starts."""
    at = 0
    while found := _span(data, at, 0):
        start, end, after = found
        yield data[at], data[start:end], after
        at = after


def _span(data: bytes, at: int, depth: int) -> tuple[int, int, int] | None:
    """Where the contents of a value start and end, and where the next value starts."""
    if at + 2 > len(data) or depth > MAX_DEPTH:
        return None
    length = data[at + 1]
    at += 2
    if length == 0x80:  # Apple leaves the length out, and marks the end with two zeros.
        end = at
        while data[end : end + 2] != b"\x00\x00":
            inner = _span(data, end, depth + 1)
            if inner is None:
                return None
            end = inner[2]
        return at, end, end + 2
    if length & 0x80:
        many = length & 0x7F
        length = int.from_bytes(data[at : at + many], "big")
        at += many
    return (at, at + length, at + length) if at + length <= len(data) else None


def inside(data: bytes) -> list[tuple[int, bytes, int]]:
    """What is inside the first value."""
    whole = next(parts(data), None)
    return list(parts(whole[1])) if whole else []


def first(data: bytes) -> bytes:
    whole = next(parts(data), None)
    return data[: whole[2]] if whole else b""


def subject(certificate: bytes) -> str:
    """The name in a certificate. Anyone can write any name there."""
    outside = inside(certificate)
    fields = list(parts(outside[0][1])) if outside else []
    if fields and fields[0][0] == FIRST:
        fields = fields[1:]
    if len(fields) < 5:
        return ""
    names = []
    for _, group, _ in parts(fields[4][1]):  # number, method, issuer, dates, subject
        pair = inside(group)
        if len(pair) == 2 and pair[0][0] == OBJECT:
            wide = pair[1][0] == 0x1E
            text = pair[1][1].decode("utf-16-be" if wide else "utf-8", "replace")
            names.append(f"{NAMES.get(pair[0][1], '?')}={text}")
    return ", ".join(names)[:500]


def certificates(signature: bytes) -> list[bytes]:
    """The certificates that come with a signature in the form PKCS #7."""
    signed = next((part for part in inside(signature) if part[0] == FIRST), None)
    held = [part[1] for part in inside(signed[1]) if part[0] == FIRST] if signed else []
    found: list[bytes] = []
    data = held[0] if held else b""
    while data and len(found) < 20:
        one = first(data)
        if not one:
            break
        found.append(one)
        data = data[len(one) :]
    return found

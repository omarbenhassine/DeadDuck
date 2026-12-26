"""Reads who signed an Android app. The same key signs all apps of one maker."""

import hashlib
import struct
from collections.abc import Iterator
from dataclasses import dataclass

MAGIC = b"APK Sig Block 42"
SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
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


@dataclass(frozen=True)
class Signer:
    scheme: str
    start: int  # of the certificate, or of the file that holds it
    length: int
    sha256: str
    subject: str


def in_block(data: bytes, directory: int) -> list[Signer]:
    """Signers from the block in front of the list of files, which Android 7 and later use."""
    if data[directory - 16 : directory] != MAGIC:
        return []
    size = struct.unpack_from("<Q", data, directory - 24)[0]
    at, end = directory - size, directory - 24
    found = []
    while at >= 0 and at + 12 <= end:
        length, number = struct.unpack_from("<QI", data, at)
        if length < 4 or at + 8 + length > end:
            break
        if number in SCHEMES and (place := _certificate(data, at + 12)):
            found.append(_signer(SCHEMES[number], data[place[0] : sum(place)], *place))
        at += 8 + length
    return found


def _certificate(data: bytes, at: int) -> tuple[int, int] | None:
    """The first certificate of the first signer."""
    # The signers, the first one, what it signed: digests, then certificates.
    at += 12
    digests = struct.unpack_from("<I", data, at)[0]
    at += 4 + digests + 4
    if at + 4 > len(data):
        return None
    length = struct.unpack_from("<I", data, at)[0]
    return (at + 4, length) if 0 < length <= len(data) - at - 4 else None


def in_file(content: bytes, start: int, length: int) -> Signer | None:
    """The signer from META-INF/*.RSA, which every version of Android can read."""
    signed = next((part for part in _open(content) if part[0] == FIRST), None)
    certificates = [part for part in _open(signed[1]) if part[0] == FIRST] if signed else []
    if not certificates:
        return None
    return _signer("v1", _first(certificates[0][1]), start, length)


def _signer(scheme: str, certificate: bytes, start: int, length: int) -> Signer:
    digest = hashlib.sha256(certificate).hexdigest()
    return Signer(scheme, start, length, digest, subject(certificate))


def _parts(data: bytes) -> Iterator[tuple[int, bytes, int]]:
    """The values that follow each other: tag, contents, and where the next one starts."""
    at = 0
    while at + 2 <= len(data):
        tag, length = data[at], data[at + 1]
        at += 2
        if length & 0x80:
            many = length & 0x7F
            length = int.from_bytes(data[at : at + many], "big")
            at += many
        if at + length > len(data):
            return
        yield tag, data[at : at + length], at + length
        at += length


def _open(data: bytes) -> list[tuple[int, bytes, int]]:
    """What is inside the first value."""
    first = next(_parts(data), None)
    return list(_parts(first[1])) if first else []


def _first(data: bytes) -> bytes:
    first = next(_parts(data), None)
    return data[: first[2]] if first else b""


def subject(certificate: bytes) -> str:
    """The name in a certificate. Anyone can write any name there."""
    outside = _open(certificate)
    inside = list(_parts(outside[0][1])) if outside else []
    if inside and inside[0][0] == FIRST:
        inside = inside[1:]
    if len(inside) < 5:
        return ""
    names = []
    for _, group, _ in _parts(inside[4][1]):  # number, method, issuer, dates, subject
        pair = _open(group)
        if len(pair) == 2 and pair[0][0] == OBJECT:
            wide = pair[1][0] == 0x1E
            text = pair[1][1].decode("utf-16-be" if wide else "utf-8", "replace")
            names.append(f"{NAMES.get(pair[0][1], '?')}={text}")
    return ", ".join(names)[:500]

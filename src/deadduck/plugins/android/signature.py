"""Reads who signed an Android app. The same key signs all apps of one maker."""

import hashlib
import struct
from dataclasses import dataclass

from deadduck_der import certificates, subject

MAGIC = b"APK Sig Block 42"
SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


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
    found = certificates(content)
    return _signer("v1", found[0], start, length) if found else None


def _signer(scheme: str, certificate: bytes, start: int, length: int) -> Signer:
    digest = hashlib.sha256(certificate).hexdigest()
    return Signer(scheme, start, length, digest, subject(certificate))

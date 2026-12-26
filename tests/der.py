"""Small certificates and signatures. None of them proves anything."""


def der(kind: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    size = len(content)
    length = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
    return bytes([kind]) + length + content


def endless(kind: int, *parts: bytes) -> bytes:
    """The same without a length, which is how Apple writes it."""
    return bytes([kind, 0x80]) + b"".join(parts) + b"\x00\x00"


def certificate(name: str) -> bytes:
    person = der(0x30, der(0x31, der(0x30, der(6, b"\x55\x04\x03"), der(12, name.encode()))))
    number, empty = der(2, b"\x01"), der(0x30)
    inside = der(0x30, der(0xA0, der(2, b"\x02")), number, empty, person, empty, person, empty)
    return der(0x30, inside, empty, der(3, b"\x00"))


def signature(*names: str, apple: bool = False) -> bytes:
    """A signature in the form PKCS #7, with a certificate for each name."""
    outer = endless if apple else der
    kind = der(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
    held = outer(0xA0, *map(certificate, names))
    signed = outer(0x30, der(2, b"\x01"), der(0x31), der(0x30), held)
    return outer(0x30, kind, outer(0xA0, signed))

"""Builds network captures packet by packet, with made-up traffic."""

import ipaddress
import struct
from collections.abc import Sequence

HOME = "10.0.2.15"
SERVER = "8.8.4.4"  # any public address
ETHERNET = bytes(12)


def ip(source: str, target: str, protocol: int, body: bytes) -> bytes:
    a, b = ipaddress.ip_address(source), ipaddress.ip_address(target)
    if a.version == 6:
        return struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + a.packed + b.packed + body
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, protocol, 0)
    return head + a.packed + b.packed + body


def ethernet(packet: bytes, tag: bytes = b"") -> bytes:
    return ETHERNET + tag + (b"\x86\xdd" if packet[0] >> 4 == 6 else b"\x08\x00") + packet


def udp(source: tuple[str, int], target: tuple[str, int], body: bytes) -> bytes:
    head = struct.pack(">HHHH", source[1], target[1], 8 + len(body), 0)
    return ethernet(ip(source[0], target[0], 17, head + body))


def tcp(
    source: tuple[str, int], target: tuple[str, int], number: int, flags: int, body: bytes = b""
) -> bytes:
    head = struct.pack(">HHIIBBHHH", source[1], target[1], number, 0, 0x50, flags, 0, 0, 0)
    return ethernet(ip(source[0], target[0], 6, head + body))


def talk(
    sent: bytes,
    received: bytes = b"",
    *,
    server: tuple[str, int] = (SERVER, 80),
    port: int = 50_000,
    piece: int = 1000,
) -> list[bytes]:
    """A whole TCP connection. The positions wrap around zero, which happens in real ones."""
    client, first = (HOME, port), 2**32 - 100
    made = [tcp(client, server, first - 1, 2), tcp(server, client, 999, 0x12)]
    for source, target, start, body in (
        (client, server, first, sent),
        (server, client, 1000, received),
    ):
        made += [
            tcp(source, target, (start + at) % 2**32, 0x18, body[at : at + piece])
            for at in range(0, len(body), piece)
        ]
    return made


def dns(name: str, *addresses: str, code: int = 0, answer: bool = True) -> bytes:
    asked = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    head = struct.pack(">HHHHHH", 7, 0x8180 | code if answer else 0x100, 1, len(addresses), 0, 0)
    told = b"".join(
        b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + ipaddress.ip_address(a).packed
        for a in addresses
    )
    return head + asked + struct.pack(">HH", 1, 1) + told


def lookup(name: str, *addresses: str, code: int = 0) -> list[bytes]:
    resolver, client = ("10.0.2.3", 53), (HOME, 40_000)
    return [
        udp(client, resolver, dns(name, answer=False)),
        udp(resolver, client, dns(name, *addresses, code=code)),
    ]


def pcap(
    packets: Sequence[bytes], *, step: float = 0.01, link: int = 1, times: Sequence[float] = ()
) -> bytes:
    made = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)]
    for number, packet in enumerate(packets):
        time = 1_700_000_000 + (times[number] if times else number * step)
        seconds, parts = int(time), round(time % 1 * 1e6)
        made += [struct.pack("<IIII", seconds, parts, len(packet), len(packet)), packet]
    return b"".join(made)


def pcapng(packets: Sequence[bytes], order: str = "<") -> bytes:
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        size = struct.pack(order + "I", len(body) + 12)
        return struct.pack(order + "I", kind) + size + body + size

    clock = struct.pack(order + "HHB3xHH", 9, 1, 9, 0, 0)  # billionths of a second
    made = [
        block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)),
        block(1, struct.pack(order + "HHI", 1, 0, 0) + clock),
    ]
    for number, packet in enumerate(packets):
        time = 1_700_000_000_000_000_000 + number * 10_000_000
        head = struct.pack(
            order + "IIIII", 0, time >> 32, time & 0xFFFFFFFF, len(packet), len(packet)
        )
        made.append(block(6, head + packet))
    return b"".join(made)


def hello(server: str = "bad.example.com") -> bytes:
    """The opening of the browser in the JA4 description, in the order it is sent."""
    ciphers = [
        "0a0a",
        "1301",
        "1302",
        "1303",
        "c02b",
        "c02f",
        "c02c",
        "c030",
        "cca9",
        "cca8",
        "c013",
        "c014",
        "009c",
        "009d",
        "002f",
        "0035",
    ]
    signatures = bytes.fromhex("0012" + "0403080404010503080505010806" + "0601" + "0a0a")
    name = server.encode()
    contents = {
        "0000": struct.pack(">HBH", len(name) + 3, 0, len(name)) + name,
        "0010": b"\x00\x0c\x02h2\x08http/1.1",
        "000d": signatures,
        "002b": bytes.fromhex("06" + "1a1a" + "0304" + "0303"),
    }
    order = [
        "1a1a",
        "001b",
        "0000",
        "0033",
        "0010",
        "4469",
        "0017",
        "002d",
        "000d",
        "0005",
        "0023",
        "0012",
        "002b",
        "ff01",
        "000b",
        "000a",
        "0015",
    ]
    extensions = b"".join(
        bytes.fromhex(kind)
        + struct.pack(">H", len(contents.get(kind, b"")))
        + contents.get(kind, b"")
        for kind in order
    )
    body = (
        b"\x03\x03"
        + bytes(32)
        + b"\0"
        + struct.pack(">H", 2 * len(ciphers))
        + bytes.fromhex("".join(ciphers))
        + b"\x01\0"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    whole = b"\x01" + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + struct.pack(">H", len(whole)) + whole


def http(path: str, body: bytes, kind: str = "text/plain", **headers: str) -> tuple[bytes, bytes]:
    more = "".join(f"{name.replace('_', '-')}: {value}\r\n" for name, value in headers.items())
    return (
        f"GET {path} HTTP/1.1\r\nHost: bad.example.com\r\n{more}\r\n".encode(),
        f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        + body,
    )

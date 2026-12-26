"""Takes packets out of a capture file, and puts the two sides of each connection together."""

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import NamedTuple

MAX_PACKETS = 2_000_000
MAX_FLOWS = 20_000
MAX_SIDE = 64 * 1024 * 1024  # bytes to keep of one side of a connection
MAX_KEPT = 512 * 1024 * 1024  # bytes to keep of all connections
TCP, UDP = 6, 17
SYN, ACK = 0x02, 0x10
SKIPPED_HEADERS = {0, 43, 60}  # IPv6 headers that come before the real one


class DamagedError(Exception):
    """The capture cannot be read further."""


class Packet(NamedTuple):
    time: float  # seconds
    link: int  # what kind of network it was taken from
    start: int
    end: int


class Piece(NamedTuple):
    number: int  # TCP's own position
    start: int  # where its bytes are in the capture
    end: int


@dataclass
class Side:
    """What one end of a connection sent."""

    pieces: list[Piece] = field(default_factory=list)
    first: int | None = None  # TCP's position of the first byte
    size: int = 0  # bytes of payload, sent again or not
    cut: bool = False


@dataclass
class Flow:
    protocol: int
    client: tuple[str, int]
    server: tuple[str, int]
    time: float
    start: int  # where its first packet is in the capture
    sure: bool  # whether the capture shows who began
    sent: Side = field(default_factory=Side)
    received: Side = field(default_factory=Side)
    answered: bool = False
    last: float = 0


def packets(data: bytes) -> Iterator[Packet]:
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _new_format(data)
    return _old_format(data)


def _old_format(data: bytes) -> Iterator[Packet]:
    orders = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e6),
        b"\xa1\xb2\xc3\xd4": (">", 1e6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e9),
        b"\xa1\xb2\x3c\x4d": (">", 1e9),
    }
    if data[:4] not in orders or len(data) < 24:
        raise DamagedError("its header is damaged")
    order, unit = orders[data[:4]]
    link = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    header = struct.Struct(order + "IIII")
    at = 24
    while at < len(data):
        if at + 16 > len(data):
            raise DamagedError("it ends in the middle of a packet")
        seconds, parts, size, _ = header.unpack_from(data, at)
        at += 16
        if at + size > len(data):
            raise DamagedError("it ends in the middle of a packet")
        yield Packet(seconds + parts / unit, link, at, at + size)
        at += size


def _new_format(data: bytes) -> Iterator[Packet]:
    order = "<"
    links: list[tuple[int, float]] = []  # the kind and the clock of each network card
    at = 0
    while at < len(data):
        if at + 12 > len(data):
            raise DamagedError("it ends in the middle of a block")
        if data[at : at + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[at + 8 : at + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        kind, size = struct.unpack_from(order + "II", data, at)
        if size < 12 or size % 4 or at + size > len(data):
            raise DamagedError("one of its blocks is damaged")
        body, end = at + 8, at + size - 4
        if kind == 1 and end - body >= 8:
            link = struct.unpack_from(order + "H", data, body)[0]
            links.append((link, _clock(data[body + 8 : end], order)))
        elif kind == 6 and end - body >= 20:
            card, high, low, kept, _ = struct.unpack_from(order + "IIIII", data, body)
            if card >= len(links) or body + 20 + kept > end:
                raise DamagedError("one of its packets is damaged")
            link, unit = links[card]
            yield Packet((high << 32 | low) / unit, link, body + 20, body + 20 + kept)
        elif kind == 3 and links and end - body >= 4:
            # A simple packet has no time.
            whole = struct.unpack_from(order + "I", data, body)[0]
            yield Packet(0, links[0][0], body + 4, min(body + 4 + whole, end))
        at += size


def _clock(options: bytes, order: str) -> float:
    """How many steps of this network card's clock make a second."""
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack_from(order + "HH", options, at)
        if code == 9 and size == 1 and at + 4 < len(options):
            value = options[at + 4]
            return float(2 ** (value & 0x7F) if value & 0x80 else 10 ** min(value, 30))
        if code == 0:
            break
        at += 4 + size + -size % 4
    return 1e6


def network_layer(data: bytes, packet: Packet) -> int | None:
    """Where the IP header starts, or None if the packet holds something else."""
    start, end = packet.start, packet.end
    if packet.link in (12, 14, 101, 228, 229):  # nothing comes before the IP header
        return start
    if packet.link in (0, 108):
        return start + 4
    places = {1: (12, 14), 113: (14, 16), 276: (0, 20)}
    if packet.link not in places:
        return None
    kind_at, after = (start + place for place in places[packet.link])
    while after <= end:
        kind = data[kind_at : kind_at + 2]
        if kind in (b"\x81\x00", b"\x88\xa8"):  # a virtual network's tag
            kind_at, after = after + 2, after + 4
            continue
        return after if kind in (b"\x08\x00", b"\x86\xdd") else None
    return None


class Capture:
    """Every connection of a capture, in the order they began."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.flows: list[Flow] = []
        self.count = 0
        self.began: float | None = None
        self.ended = 0.0
        self.problems: dict[str, None] = {}
        self._open: dict[tuple[int, str, int, str, int], Flow] = {}
        self._kept = 0
        try:
            for packet in packets(data):
                if self.count >= MAX_PACKETS:
                    self.problems[f"only the first {MAX_PACKETS} packets were read"] = None
                    break
                self.count += 1
                if packet.time:
                    self.began = packet.time if self.began is None else self.began
                    self.ended = max(self.ended, packet.time)
                self._take(packet)
        except DamagedError as error:
            self.problems[f"the capture was read up to where {error}"] = None

    def _take(self, packet: Packet) -> None:
        data = self.data
        at = network_layer(data, packet)
        if at is None or at + 20 > packet.end:
            return
        version = data[at] >> 4
        if version == 4:
            total = struct.unpack_from(">H", data, at + 2)[0]
            # Network cards that split packets themselves leave the size out.
            end = min(packet.end, at + total) if total else packet.end
            fragment = struct.unpack_from(">H", data, at + 6)[0]
            protocol, header = data[at + 9], at + (data[at] & 15) * 4
            source, target = data[at + 12 : at + 16], data[at + 16 : at + 20]
            if fragment & 0x3FFF:
                self.problems["packets that were sent in fragments were not put together"] = None
                if fragment & 0x1FFF:
                    return
        elif version == 6 and at + 40 <= packet.end:
            size = struct.unpack_from(">H", data, at + 4)[0]
            end = min(packet.end, at + 40 + size) if size else packet.end
            protocol, header = data[at + 6], at + 40
            source, target = data[at + 8 : at + 24], data[at + 24 : at + 40]
            while protocol in SKIPPED_HEADERS and header + 8 <= end:
                protocol, header = data[header], header + (data[header + 1] + 1) * 8
        else:
            return
        if protocol == UDP and header + 8 <= end:
            self._add(packet, protocol, source, target, header, header + 8, end)
        elif protocol == TCP and header + 20 <= end:
            self._add(
                packet, protocol, source, target, header, header + (data[header + 12] >> 4) * 4, end
            )

    def _add(
        self,
        packet: Packet,
        protocol: int,
        source: bytes,
        target: bytes,
        header: int,
        body: int,
        end: int,
    ) -> None:
        ports = struct.unpack_from(">HH", self.data, header)
        here = (_address(source), ports[0])
        there = (_address(target), ports[1])
        flags = self.data[header + 13] if protocol == TCP else 0
        flow = self._open.get((protocol, *here, *there))
        begins = protocol == TCP and flags & (SYN | ACK) == SYN
        number = struct.unpack_from(">I", self.data, header + 4)[0] if protocol == TCP else 0
        # The same ports can be used again for a new connection.
        if flow is None or (begins and flow.sent.first != (number + 1) % 2**32):
            if len(self.flows) >= MAX_FLOWS:
                self.problems[f"only the first {MAX_FLOWS} connections were read"] = None
                return
            # Without the first packet, the end with the lower port is most likely the server.
            swapped = not begins and (
                (protocol == TCP and flags & SYN) or here[1] < min(there[1], 1024)
            )
            ends = (there, here) if swapped else (here, there)
            sure = bool(protocol == TCP and flags & SYN)
            flow = Flow(protocol, *ends, packet.time, packet.start, sure)
            self.flows.append(flow)
            self._open[(protocol, *here, *there)] = flow
            self._open[(protocol, *there, *here)] = flow
        flow.last = packet.time
        side = flow.sent if here == flow.client else flow.received
        flow.answered |= side is flow.received
        if flags & SYN:
            side.first = (number + 1) % 2**32
        if body >= end:
            return
        size = end - body
        side.size += size
        if side.size > MAX_SIDE or self._kept > MAX_KEPT:
            side.cut = True
            return
        self._kept += size
        side.pieces.append(Piece(number, body, end))


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


class Stream:
    """All that one side sent over TCP, as one text, up to the first missing part."""

    def __init__(self, data: bytes, side: Side) -> None:
        self.complete = not side.cut
        self._places: list[tuple[int, int]] = []  # position in the stream, and in the capture
        parts = []
        length = 0
        if side.pieces:
            first = side.pieces[0].number if side.first is None else side.first
            # Positions start again from zero after 4 GB, so they are counted from the first.
            ordered = sorted(
                ((piece.number - first + 2**31) % 2**32 - 2**31, piece) for piece in side.pieces
            )
            if side.first is None:
                length = ordered[0][0]
            base = length
            for position, piece in ordered:
                if position > length:
                    self.complete = False
                    break
                fresh = piece.start + length - position  # the rest was sent before
                if fresh < piece.end:
                    self._places.append((length - base, fresh))
                    parts.append(data[fresh : piece.end])
                    length += piece.end - fresh
        self.data = b"".join(parts)

    def place(self, position: int, size: int) -> tuple[int, int]:
        """Where in the capture this part of the stream is, as far as it is in one packet."""
        low, high = 0, len(self._places)
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if self._places[middle][0] <= position else (low, middle)
        began, at = self._places[low]
        after = self._places[low + 1][0] if low + 1 < len(self._places) else len(self.data)
        return at + position - began, max(1, min(size, after - position))

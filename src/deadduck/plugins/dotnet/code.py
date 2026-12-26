"""Reads the code of .NET methods, to see which functions and texts they use and where."""

import struct
from collections.abc import Iterator

# How many bytes follow each instruction. Those not listed have none.
OPERANDS = dict.fromkeys([*range(0x0E, 0x14), 0x1F, *range(0x2B, 0x38), 0xDE], 1)
OPERANDS |= dict.fromkeys([0x20, 0x22, *range(0x27, 0x2A), *range(0x38, 0x45)], 4)
OPERANDS |= dict.fromkeys([*range(0x6F, 0x76), 0x79, *range(0x7B, 0x82), 0x8C, 0x8D, 0x8F], 4)
OPERANDS |= dict.fromkeys([0xA3, 0xA4, 0xA5, 0xC2, 0xC6, 0xD0, 0xDD], 4)
OPERANDS |= {0x21: 8, 0x23: 8}
LONGER = dict.fromkeys(range(0x09, 0x0F), 2) | dict.fromkeys([0x06, 0x07, 0x15, 0x16, 0x1C], 4)
LONGER |= {0x12: 1, 0x19: 1}
UNUSED = {0x24, 0x77, 0x78, *range(0xA6, 0xB3), *range(0xBB, 0xC2), 0xC4, 0xC5, *range(0xC7, 0xD0)}
UNUSED |= {*range(0xE1, 0xFE), 0xFF}
SWITCH, TEXT = 0x45, 0x72
CALLS = {0x28, 0x6F, 0x73}  # call, callvirt, newobj
CALLS_LONGER = {0x06, 0x07}  # a function handed on, to be called later


class NotCodeError(Exception):
    pass


def body(data: bytes, start: int) -> tuple[int, int]:
    """Where a method's instructions begin, and how long they are."""
    if start >= len(data):
        raise NotCodeError
    if data[start] & 3 == 2:
        return start + 1, data[start] >> 2
    if data[start] & 3 != 3 or start + 12 > len(data) or data[start + 1] >> 4 != 3:
        raise NotCodeError
    return start + 12, int(struct.unpack_from("<I", data, start + 4)[0])


def uses(data: bytes, start: int) -> Iterator[tuple[int, int]]:
    """The place and number of everything a method calls, and of every text it loads."""
    at, length = body(data, start)
    end = at + length
    if end > len(data):
        raise NotCodeError
    while at < end:
        place, code = at, data[at]
        at += 1
        wanted = code == TEXT or code in CALLS
        if code == 0xFE:
            if at >= end or data[at] > 0x1E:
                raise NotCodeError
            wanted = data[at] in CALLS_LONGER
            size = LONGER.get(data[at], 0)
            at += 1
        elif code == SWITCH:
            if at + 4 > end:
                raise NotCodeError
            size = 4 + 4 * int(struct.unpack_from("<I", data, at)[0])
        elif code in UNUSED:
            raise NotCodeError
        else:
            size = OPERANDS.get(code, 0)
        if at + size > end:
            raise NotCodeError
        if wanted:
            yield place, struct.unpack_from("<I", data, at)[0]
        at += size

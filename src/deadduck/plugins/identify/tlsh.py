"""TLSH, a fingerprint that stays nearly the same when a file changes a little.

This follows the method of Trend Micro (https://github.com/trendmicro/tlsh, Apache-2.0) exactly,
so the values can be looked up elsewhere. The table of byte values is from that program.
"""

import math
import mmap

import numpy as np

SMALLEST, LARGEST = 50, 64 * 1024 * 1024
PIECE = 1024 * 1024  # counted at once, to need little memory
BUCKETS = 128
# A fixed order of the 256 byte values, from the original program.
TABLE = bytes.fromhex(
    """
0157310cb0b266a679c10654f9e62ca30ec5d5b5a155da5040ef18e2ec8e26c86eb168678dfdff324d6551122d601fde
196bbe4656edf02248f214d6f4e395eb61ea39163cfa52afd0057fc76f3e87f8aea9d33a429a6ac3f5ab11bbb6b300f3
8438944b80859e64827e5b0d99f6d8db7744df4e5358c9637a0b5c208872340a8a1e30b79c233d1a8f4afb5e81a23f98
aa0773a7f1ce0396373b97dc5a3517837dad0fee4f5f59106989e1e0d9a0257b7649029d2e74099186e4cfd4cad745e5
1bbc437ca8fc2a041d6c15f713cd27cbe928ba93c6c09b21a4bf62cca5b4754c8c24d2ac29369f08b9e871c4e72f9278
33411c90fedd5dbdc28b702b476db8d1
"""
)
# A starting value, and which two of the four bytes before each byte it is mixed with.
MIXES = ((49, 1, 2), (12, 1, 3), (178, 2, 3), (166, 2, 4), (84, 1, 4), (230, 3, 4))


def tlsh(data: bytes | mmap.mmap) -> str:
    """The fingerprint, or "" for a file that is too short or too plain to have one."""
    if not SMALLEST <= len(data) <= LARGEST:
        return ""
    values = np.frombuffer(data, np.uint8)
    table = np.frombuffer(TABLE, np.uint8)
    totals = np.zeros(256, np.int64)
    check = 0
    for start in range(4, len(values), PIECE):
        end = min(start + PIECE, len(values))
        # The bytes of this piece, and those that stand one to four places before each of them.
        now, *back = (values[start - steps : end - steps] for steps in range(5))
        for salt, first, second in MIXES:
            mixed = table[table[table[now ^ salt] ^ back[first - 1]] ^ back[second - 1]]
            totals += np.bincount(mixed, minlength=256)
        for byte in table[table[now ^ 1] ^ back[0]].tobytes():
            check = TABLE[byte ^ check]
    buckets = [int(total) for total in totals[:BUCKETS]]
    ranked = sorted(buckets)
    low, middle, high = (ranked[BUCKETS * part // 4 - 1] for part in (1, 2, 3))
    if high == 0 or sum(1 for bucket in buckets if bucket) <= BUCKETS // 2:
        return ""
    code = bytearray()
    for start in range(0, BUCKETS, 4):
        levels = [(b > low) + (b > middle) + (b > high) for b in buckets[start : start + 4]]
        code.append(sum(level << 2 * place for place, level in enumerate(levels)))
    ratios = (low * 100 // high % 16) << 4 | middle * 100 // high % 16
    head = bytes([_swapped(check), _swapped(length_level(len(data))), ratios])
    return "T1" + (head + bytes(reversed(code))).hex().upper()


def length_level(length: int) -> int:
    if length <= 656:
        return math.floor(math.log(length) / math.log(1.5)) & 255
    if length <= 3199:
        return math.floor(math.log(length) / math.log(1.3) - 8.72777) & 255
    return math.floor(math.log(length) / math.log(1.1) - 62.5472) & 255


def _swapped(byte: int) -> int:
    return (byte & 15) << 4 | byte >> 4

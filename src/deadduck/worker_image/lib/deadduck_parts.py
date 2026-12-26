"""Finds the parts of a firmware image: compressed kernels, file systems and headers.

Two bytes that look right prove nothing in a file of many megabytes, so every part is checked by
its own header, and by its checksum where it has one.
"""

import heapq
import struct
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass

ERASED = 0xFFFFFFFF


@dataclass(frozen=True)
class Part:
    kind: str
    start: int
    length: int
    name: str = ""

    @property
    def end(self) -> int:
        return self.start + self.length


def flash_sum(data: bytes) -> int:
    """The checksum of UBI and UBIFS, which leaves out the last step of the usual one."""
    return zlib.crc32(data) ^ ERASED


def jffs2_sum(data: bytes) -> int:
    return zlib.crc32(data, ERASED) ^ ERASED


def _squashfs(data: bytes, at: int) -> Part | None:
    order = "<" if data[at : at + 4] in (b"hsqs", b"shsq") else ">"
    if at + 96 > len(data):
        return None
    major, minor = struct.unpack_from(order + "HH", data, at + 28)
    if not 1 <= major <= 4 or minor > 1:
        return None
    length = len(data) - at
    if major == 4:
        block, log = struct.unpack_from(order + "I6xH", data, at + 12)
        used = struct.unpack_from(order + "Q", data, at + 40)[0]
        if not 12 <= log <= 20 or block != 1 << log or used < 96:
            return None
        length = min(length, used + -used % 4096)
    return Part("squashfs", at, length)


def _cramfs(data: bytes, at: int) -> Part | None:
    start = at - 16
    if start < 0 or data[start : start + 4] not in (b"\x45\x3d\xcd\x28", b"\x28\xcd\x3d\x45"):
        return None
    order = "<" if data[start] == 0x45 else ">"
    size = struct.unpack_from(order + "I", data, start + 4)[0]
    return Part("cramfs", start, min(size, len(data) - start)) if size > 76 else None


def _ext(data: bytes, at: int) -> Part | None:
    start = at - 1080
    if start < 0 or start % 512 or at + 40 > len(data):
        return None
    files, blocks = struct.unpack_from("<II", data, start + 1024)
    log, state = struct.unpack_from("<I", data, start + 1048)[0], data[at + 2]
    revision = struct.unpack_from("<I", data, start + 1100)[0]
    if not files or not blocks or log > 6 or state > 7 or revision > 1:
        return None
    return Part("ext", start, min(blocks * (1024 << log), len(data) - start))


def _jffs2(data: bytes, at: int) -> Part | None:
    order = "<" if data[at] == 0x85 else ">"
    if at + 12 > len(data) or jffs2_sum(data[at : at + 8]) != _u32(order, data, at + 8):
        return None
    end = at
    while end + 12 <= len(data):  # nodes follow each other, with erased space between them
        size = _u32(order, data, end + 4)
        node = data[end : end + 2] == data[at : at + 2] and size >= 12
        if node and jffs2_sum(data[end : end + 8]) == _u32(order, data, end + 8):
            end += size + -size % 4
            continue
        follow = data.find(data[at : at + 2], end)
        while follow >= 0 and (follow - at) % 4:
            follow = data.find(data[at : at + 2], follow + 1)
        if follow < 0 or data[end:follow].strip(b"\xff\x00"):
            break
        end = follow
        size = _u32(order, data, end + 4) if end + 12 <= len(data) else 0
        if size < 12 or jffs2_sum(data[end : end + 8]) != _u32(order, data, end + 8):
            break
    return Part("jffs2", at, min(end, len(data)) - at)


def _ubi(data: bytes, at: int) -> Part | None:
    if not _ubi_block(data, at):
        return None
    follow = data.find(b"UBI#", at + 4)
    while follow >= 0 and not _ubi_block(data, follow):
        follow = data.find(b"UBI#", follow + 4)
    size = follow - at if follow >= 0 else len(data) - at
    end = at
    while end < len(data) and (_ubi_block(data, end) or not data[end : end + 64].strip(b"\xff")):
        end += size
    return Part("ubi", at, min(end, len(data)) - at, str(size))


def _ubi_block(data: bytes, at: int) -> bool:
    head = data[at : at + 64]
    return head[:5] == b"UBI#\x01" and flash_sum(head[:60]) == int.from_bytes(head[60:], "big")


def _ubifs(data: bytes, at: int) -> Part | None:
    if at + 24 > len(data):
        return None
    size = _u32("<", data, at + 16)
    if data[at + 20] != 6 or not 24 <= size <= 4096:  # the first node describes the file system
        return None
    if flash_sum(data[at + 8 : at + size]) != _u32("<", data, at + 4):
        return None
    block, count = struct.unpack_from("<II", data, at + 36)
    return Part("ubifs", at, min(block * count, len(data) - at))


def _uimage(data: bytes, at: int) -> Part | None:
    head = data[at : at + 64]
    if len(head) < 64 or zlib.crc32(head[:4] + bytes(4) + head[8:]) != _u32(">", head, 4):
        return None
    name = head[32:].split(b"\x00")[0].decode("ascii", "replace")
    return Part("uimage", at, 64, name)  # what follows is found as a part of its own


def _tree(data: bytes, at: int) -> Part | None:
    """A list of devices, or an image that holds a kernel and more. The parts in it follow."""
    if at + 40 > len(data):
        return None
    size, structure, strings, _, version = struct.unpack_from(">5I", data, at + 4)
    fits = 40 <= structure < size and 40 <= strings <= size and at + size <= len(data)
    return Part("tree", at, 40) if fits and version in (16, 17) else None


def _uefi(data: bytes, at: int) -> Part | None:
    start = at - 40
    if start < 0 or at + 16 > len(data):
        return None
    size, _, _, head = struct.unpack_from("<Q4sIH", data, start + 32)
    if not 56 <= head <= 4096 or head % 2 or size <= head or start + head > len(data):
        return None
    if sum(struct.unpack_from(f"<{head // 2}H", data, start)) & 0xFFFF:
        return None
    return Part("uefi", start, min(size, len(data) - start))


def _cpio(data: bytes, at: int) -> Part | None:
    end = at
    while data[end : end + 6] in (b"070701", b"070702"):
        try:
            size, name = int(data[end + 54 : end + 62], 16), int(data[end + 94 : end + 102], 16)
        except ValueError:
            return None
        title = data[end + 110 : end + 110 + name - 1]
        end += 110 + name + -(110 + name) % 4
        end += size + -size % 4
        if title == b"TRAILER!!!":
            return Part("cpio", at, min(end, len(data)) - at)
    return None


def _packed(kind: str) -> Callable[[bytes, int], Part | None]:
    """A compressed part. Only unpacking it shows whether it is one, and where it ends."""
    return lambda data, at: Part(kind, at, 0)


def _bzip2(data: bytes, at: int) -> Part | None:
    start = at - 4
    return Part("bzip2", start, 0) if start >= 0 and data[start : start + 3] == b"BZh" else None


def _lzma(data: bytes, at: int) -> Part | None:
    if at + 13 > len(data):
        return None
    window, size = struct.unpack_from("<IQ", data, at + 1)
    known = size == 2**64 - 1 or 1024 <= size < 1 << 29
    return Part("lzma", at, 0) if known and window.bit_count() == 1 and window >= 1 << 16 else None


def _u32(order: str, data: bytes, at: int) -> int:
    return int(struct.unpack_from(order + "I", data, at)[0])


type Check = Callable[[bytes, int], Part | None]
KINDS: list[tuple[bytes, Check]] = [
    *((magic, _squashfs) for magic in (b"hsqs", b"sqsh", b"shsq", b"qshs")),
    (b"Compressed ROMFS", _cramfs),
    (b"\x53\xef", _ext),
    (b"\x85\x19", _jffs2),
    (b"\x19\x85", _jffs2),
    (b"UBI#", _ubi),
    (b"\x31\x18\x10\x06", _ubifs),
    (b"\x27\x05\x19\x56", _uimage),
    (b"\xd0\x0d\xfe\xed", _tree),
    (b"_FVH", _uefi),
    (b"07070", _cpio),
]
PACKED: list[tuple[bytes, Check]] = [
    (b"\x1f\x8b\x08", _packed("gzip")),
    (b"\xfd7zXZ\x00", _packed("xz")),
    (b"1AY&SY", _bzip2),
    (b"\x28\xb5\x2f\xfd", _packed("zstd")),
    (b"\x02\x21\x4c\x18", _packed("lz4")),
    (b"\x5d\x00\x00", _lzma),
    (b"\x6d\x00\x00", _lzma),
]
# Parts that only a device has. A compressed file alone can be in anything.
SURE = {"squashfs", "cramfs", "jffs2", "ubi", "ubifs", "uimage", "uefi"}


def parts(data: bytes, unpacks: Callable[[Part], int] | None = None) -> Iterator[Part]:
    """The parts in their order. None lies inside another.

    ``unpacks`` is asked about each compressed part, and gives its length, or 0 if it is none.
    Without it, compressed parts are left out.
    """
    kinds = [*KINDS, *PACKED] if unpacks else KINDS
    # Where each beginning comes next. One search for all of them would be ten times slower.
    following = [
        (place, number)
        for number in range(len(kinds))
        if (place := data.find(kinds[number][0])) >= 0
    ]
    heapq.heapify(following)
    at = taken = 0
    while following:
        place, number = heapq.heappop(following)
        magic, check = kinds[number]
        if place >= at:
            part = check(data, place)
            if part and not part.length and unpacks:
                part = Part(part.kind, part.start, unpacks(part))
            if part and part.length and part.start >= taken:
                yield part
                at = taken = part.end
        if (place := data.find(magic, max(place + 1, at))) >= 0:
            heapq.heappush(following, (place, number))


def is_firmware(data: bytes) -> bool:
    return any(part.kind in SURE or (not part.start and part.kind == "ext") for part in parts(data))

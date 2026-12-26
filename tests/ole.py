"""Writes OLE files, the container of old Office documents, Outlook messages and MSI installers."""

import struct
from collections.abc import Mapping

SECTOR, SMALL, CUTOFF = 512, 64, 4096
FREE, END, FAT_SECTOR = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD

type Tree = Mapping[str, "bytes | Tree"]


def pad(data: bytes, size: int) -> bytes:
    return data + bytes(-len(data) % size)


def chain(first: int, count: int) -> list[int]:
    return [*range(first + 1, first + count), END] if count else []


def ole(tree: Tree, class_id: bytes = bytes(16)) -> bytes:
    """An OLE file with these streams. A mapping inside the mapping becomes a folder."""
    entries: list[list[object]] = [["Root Entry", 5, FREE, FREE, b""]]  # name, kind, next, child
    _add(entries, 0, tree)
    small, small_fat = b"", list[int]()
    body, fat = b"", list[int]()
    places: list[tuple[int, int]] = []
    for _, _, _, _, content in entries:
        assert isinstance(content, bytes)
        if 0 < len(content) < CUTOFF:
            places.append((len(small_fat), len(content)))
            small_fat += chain(len(small_fat), -(-len(content) // SMALL))
            small += pad(content, SMALL)
        else:
            places.append((len(fat) if content else END, len(content)))
            fat += chain(len(fat), -(-len(content) // SECTOR))
            body += pad(content, SECTOR)
    places[0] = (len(fat) if small else END, len(small))
    fat += chain(len(fat), -(-len(small) // SECTOR))
    body += pad(small, SECTOR)
    small_table = b"".join(struct.pack("<I", value) for value in small_fat)
    small_table += b"\xff" * (-len(small_table) % SECTOR)
    small_start, small_count = len(fat), len(small_table) // SECTOR
    fat += chain(len(fat), small_count)
    body += small_table

    directory = b""
    for number, (entry, (start, size)) in enumerate(zip(entries, places, strict=True)):
        name, kind, after, child, _ = entry
        raw = str(name).encode("utf-16-le") + b"\x00\x00"
        directory += raw.ljust(64, b"\x00") + struct.pack("<HBB", len(raw), kind, 1)
        directory += struct.pack("<III", FREE, after, child)
        directory += (class_id if number == 0 else bytes(16)) + bytes(20)
        directory += struct.pack("<IQ", start, size)
    while len(directory) % SECTOR:
        directory += bytes(68) + struct.pack("<III", FREE, FREE, FREE) + bytes(48)
    directory_start = len(fat)
    fat += chain(len(fat), len(directory) // SECTOR)
    body += directory

    fat_count = 1
    while (len(fat) + fat_count) * 4 > fat_count * SECTOR:
        fat_count += 1
    assert fat_count <= 109, "too large for this simple writer"
    fat_places = list(range(len(fat), len(fat) + fat_count))
    fat += [FAT_SECTOR] * fat_count
    table = b"".join(struct.pack("<I", value) for value in fat)
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16)
    header += struct.pack("<HHHHH6x", 0x3E, 3, 0xFFFE, 9, 6)
    header += struct.pack("<III4xI", 0, fat_count, directory_start, CUTOFF)
    header += struct.pack("<II", small_start if small_count else END, small_count)
    header += struct.pack("<II", END, 0)
    header += b"".join(struct.pack("<I", place) for place in fat_places).ljust(436, b"\xff")
    return header + body + table + b"\xff" * (-len(table) % SECTOR)


def _add(entries: list[list[object]], parent: int, tree: Tree) -> None:
    before = None
    for name, content in tree.items():
        number = len(entries)
        folder = not isinstance(content, bytes)
        entries.append([name, 1 if folder else 2, FREE, FREE, b"" if folder else content])
        if before is None:
            entries[parent][3] = number
        else:
            entries[before][2] = number
        before = number
        if not isinstance(content, bytes):
            _add(entries, number, content)

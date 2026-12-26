"""Reads the tables of a Windows installer package (MSI)."""

import struct
from typing import Any

LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
TEXT, OPTIONAL, STREAM = 0x0800, 0x1000, 0x0900
MAX_ROWS = 200_000

type Row = dict[str, Any]


def plain_name(name: str) -> str:
    """The name of a part. MSI packs two letters into one sign, and puts "!" before tables."""
    made = ""
    for sign in map(ord, name):
        if 0x3800 <= sign < 0x4800:
            made += LETTERS[sign - 0x3800 & 63] + LETTERS[sign - 0x3800 >> 6 & 63]
        elif 0x4800 <= sign < 0x4840:
            made += LETTERS[sign - 0x4800]
        elif sign == 0x4840:
            made += "!"
        else:
            made += chr(sign)
    return made


class Tables:
    def __init__(self, parts: dict[str, bytes]) -> None:
        self._parts = parts
        pool = parts.get("!_StringPool", b"")
        if len(pool) < 4:
            raise ValueError("the list of texts is missing")
        page, flags = struct.unpack_from("<HH", pool)
        self._wide = 3 if flags & 0x8000 else 2  # bytes for the number of a text
        self._encoding = "utf-8" if page in (0, 65001) else f"cp{page}"
        self._texts = self._read_texts(pool, parts.get("!_StringData", b""))
        self._columns: dict[str, list[tuple[str, int]]] = {}
        shape = [("Table", TEXT), ("Number", 2), ("Name", TEXT), ("Type", 2)]
        for row in self._rows("_Columns", shape):
            kind = (row["Type"] or 0) & 0xFFFF
            self._columns.setdefault(str(row["Table"]), []).append((str(row["Name"]), kind))

    def _read_texts(self, pool: bytes, data: bytes) -> list[str]:
        found, at, start = [""], 4, 0
        while at + 4 <= len(pool):
            length, uses = struct.unpack_from("<HH", pool, at)
            at += 4
            if length == 0 and uses and at + 4 <= len(pool):  # A long text has a second entry.
                low, high = struct.unpack_from("<HH", pool, at)
                length = high << 16 | low if high else low | uses << 16
                at += 4
            raw = data[start : start + length]
            try:
                found.append(raw.decode(self._encoding, "replace"))
            except LookupError:
                found.append(raw.decode("latin-1"))
            start += length
        return found

    def rows(self, table: str) -> list[Row]:
        columns = self._columns.get(table)
        return self._rows(table, columns) if columns else []

    def names(self) -> list[str]:
        return sorted(self._columns)

    def _rows(self, table: str, columns: list[tuple[str, int]]) -> list[Row]:
        data = self._parts.get("!" + table, b"")
        widths = [self._width(kind) for _, kind in columns]
        count = min(len(data) // sum(widths), MAX_ROWS)
        rows: list[Row] = [{} for _ in range(count)]
        start = 0
        total = len(data) // sum(widths)
        for (name, kind), width in zip(columns, widths, strict=True):
            for number, row in enumerate(rows):
                at = start + number * width
                value = int.from_bytes(data[at : at + width], "little")
                row[name] = self._value(value, kind, width)
            start += total * width
        return rows

    def _width(self, kind: int) -> int:
        if kind & ~OPTIONAL & 0xFFFF == STREAM:
            return 2
        if kind & TEXT:
            return self._wide
        return 2 if kind & 0xFF <= 2 else 4

    def _value(self, value: int, kind: int, width: int) -> Any:
        if kind & TEXT and kind & ~OPTIONAL & 0xFFFF != STREAM:
            return self._texts[value] if value < len(self._texts) else ""
        # Numbers are stored so that 0 can mean "nothing".
        return value - (1 << width * 8 - 1) if value else None

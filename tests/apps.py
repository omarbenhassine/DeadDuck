"""Small, harmless Android apps, built byte by byte."""

import hashlib
import io
import struct
import zipfile
import zlib
from collections.abc import Mapping, Sequence

NUMBERS = {"name": 0x01010003, "permission": 0x01010006, "priority": 0x0101001C}
NUMBERS |= {"label": 0x01010001, "targetSdkVersion": 0x01010270, "enabled": 0x0101000E}

type Tag = tuple[str, dict[str, str | int | bool], list[Tag]]


def tag(kind: str, /, *inside: Tag, **values: str | int | bool) -> Tag:
    return (kind, values, list(inside))


def shown(name: str) -> Tag:
    """An activity with an icon."""
    main = tag("action", name="android.intent.action.MAIN")
    launcher = tag("category", name="android.intent.category.LAUNCHER")
    return tag("activity", tag("intent-filter", main, launcher), name=name)


def hearing(kind: str, action: str, **more: str | int | bool) -> Tag:
    """A part of the app that waits for something to happen."""
    return tag(kind, tag("intent-filter", tag("action", name=action), **more), name=".Part")


def asking(*permissions: str) -> list[Tag]:
    return [tag("uses-permission", name=f"android.permission.{name}") for name in permissions]


def _texts(texts: Sequence[str], *, wide: bool) -> bytes:
    starts, body = b"", b""
    for text in texts:
        starts += struct.pack("<I", len(body))
        if wide:
            body += struct.pack("<H", len(text)) + text.encode("utf-16-le") + bytes(2)
        else:
            raw = text.encode()
            body += bytes([len(text), len(raw)]) + raw + b"\x00"
    body += bytes(-len(body) % 4)
    start = 28 + len(starts)
    flags = 0 if wide else 0x100
    size = start + len(body)
    return struct.pack("<HHIIIIII", 1, 28, size, len(texts), 0, flags, start, 0) + starts + body


def manifest(*inside: Tag, wide: bool = True, nameless: bool = False) -> bytes:
    """The binary form of a manifest. ``nameless`` leaves the names of the values out."""
    numbered = list(NUMBERS)
    names = [*(("",) * len(numbered) if nameless else numbered)]
    body = b""

    def place(text: str) -> int:
        if text in numbered:
            return numbered.index(text)
        if text not in names:
            names.append(text)
        return names.index(text)

    def write(item: Tag) -> None:
        nonlocal body
        name, values, children = item
        rows = b""
        for key, value in values.items():
            if isinstance(value, bool):
                kind, raw, number = 0x12, 0xFFFFFFFF, 0xFFFFFFFF if value else 0
            elif isinstance(value, int):
                kind, raw, number = 0x10, 0xFFFFFFFF, value
            elif value.startswith("@"):
                kind, raw, number = 1, 0xFFFFFFFF, int(value[1:], 16)
            else:
                kind, raw, number = 3, place(value), place(value)
            rows += struct.pack("<IIIHBBI", 0xFFFFFFFF, place(key), raw, 8, 0, kind, number)
        head = struct.pack("<II", 1, 0xFFFFFFFF)
        inner = struct.pack("<IIHHHHHH", 0xFFFFFFFF, place(name), 20, 20, len(values), 0, 0, 0)
        body += struct.pack("<HHI", 0x102, 16, 16 + len(inner) + len(rows)) + head + inner + rows
        for child in children:
            write(child)
        body += struct.pack("<HHI", 0x103, 16, 24) + head
        body += struct.pack("<II", 0xFFFFFFFF, place(name))

    write(("manifest", {"package": "com.example.app"}, list(inside)))
    pool = _texts(names, wide=wide)
    numbers = struct.pack(
        f"<HHI{len(numbered)}I", 0x180, 8, 8 + 4 * len(numbered), *NUMBERS.values()
    )
    whole = pool + numbers + body
    return struct.pack("<HHI", 3, 8, 8 + len(whole)) + whole


def resources(text: str) -> bytes:
    """A table where 0x7f010000 stands for 0x7f010001, and that for ``text``."""
    entries = struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, 1, 0x7F010001)
    entries += struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, 3, 0)
    head, config = 20 + 64, struct.pack("<I", 64) + bytes(60)
    size = head + 8 + len(entries)
    table = struct.pack("<HHIBBHII", 0x201, head, size, 1, 0, 0, 2, head + 8) + config
    table += struct.pack("<II", 0, 16) + entries
    package = struct.pack("<HHII", 0x200, 288, 288 + len(table), 0x7F) + bytes(276) + table
    pool = _texts([text], wide=False)
    whole = struct.pack("<I", 1) + pool + package
    return struct.pack("<HHI", 2, 12, 8 + len(whole)) + whole


def code(
    classes: Sequence[str] = ("com.example.app.Main",),
    methods: Sequence[tuple[str, str]] = (),
    texts: Sequence[str] = (),
) -> bytes:
    """A DEX file. The classes are empty, and the methods belong to others."""
    base = "Ljava/lang/Object;"
    own = ["L" + name.replace(".", "/") + ";" for name in classes]
    types = sorted({base, "V", *own, *(owner for owner, _ in methods)})
    names = sorted(
        {*types, *(name for _, name in methods), *texts}, key=lambda t: t.encode("utf-16-be")
    )
    protos = struct.pack("<III", names.index("V"), types.index("V"), 0)
    rows = sorted((types.index(owner), names.index(name)) for owner, name in methods)
    counts = [len(names), len(types), 1, 0, len(rows), len(own)]
    starts, at = [], 112
    for count, width in zip(counts, (4, 4, 12, 8, 8, 32), strict=True):
        starts.append(at if count else 0)
        at += count * width
    pool, places = b"", []
    for name in names:
        places.append(at + len(pool))
        pool += bytes([len(name)]) + name.encode() + b"\x00"
    body = struct.pack(f"<{len(names)}I", *places)
    body += struct.pack(f"<{len(types)}I", *(names.index(name) for name in types)) + protos
    body += b"".join(struct.pack("<HHI", owner, 0, name) for owner, name in rows)
    for name in own:
        above = types.index(base)
        body += struct.pack("<8I", types.index(name), 1, above, 0, 0xFFFFFFFF, 0, 0, 0)
    pool += bytes(-(at + len(pool)) % 4)
    listed = [(0, 1, 0)]
    kinds = (1, 2, 3, 4, 5, 6)
    listed += [(k, c, s) for k, c, s in zip(kinds, counts, starts, strict=True) if c]
    listed += [(0x2002, len(names), at), (0x1000, 1, at + len(pool))]
    parts = b"".join(struct.pack("<HHII", kind, 0, count, start) for kind, count, start in listed)
    pool += struct.pack("<I", len(listed)) + parts
    tables = [value for pair in zip(counts, starts, strict=True) for value in pair]
    size, data = at + len(pool), len(pool)
    map_at = size - len(parts) - 4
    rest = struct.pack("<20I", size, 112, 0x12345678, 0, 0, map_at, *tables, data, at) + body + pool
    signed = hashlib.sha1(rest, usedforsecurity=False).digest() + rest
    return b"dex\n035\x00" + struct.pack("<I", zlib.adler32(signed)) + signed


def _der(kind: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    size = len(content)
    length = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
    return bytes([kind]) + length + content


def certificate(name: str) -> bytes:
    person = _der(0x30, _der(0x31, _der(0x30, _der(6, b"\x55\x04\x03"), _der(12, name.encode()))))
    number, empty = _der(2, b"\x01"), _der(0x30)
    inside = _der(0x30, _der(0xA0, _der(2, b"\x02")), number, empty, person, empty, person, empty)
    return _der(0x30, inside, empty, _der(3, b"\x00"))


def old_signature(name: str) -> bytes:
    """What META-INF/CERT.RSA holds."""
    kind = _der(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
    signed = _der(0x30, _der(2, b"\x01"), _der(0x31), _der(0x30), _der(0xA0, certificate(name)))
    return _der(0x30, kind, _der(0xA0, signed))


def _counted(*parts: bytes) -> bytes:
    content = b"".join(parts)
    return struct.pack("<I", len(content)) + content


def package(
    files: Mapping[str, bytes], signer: str | None = "Example", *, stored: bool = False
) -> bytes:
    """An app with these files, signed in the way of Android 7 unless ``signer`` is None."""
    made = io.BytesIO()
    how = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(made, "w", how) as target:
        for name, content in files.items():
            target.writestr(zipfile.ZipInfo(name), content, how)
    data = made.getvalue()
    if signer is None:
        return data
    end = data.rfind(b"PK\x05\x06")
    start = struct.unpack_from("<I", data, end + 16)[0]
    signed = _counted(_counted(b"digests"), _counted(_counted(certificate(signer))), _counted())
    value = struct.pack("<I", 0x7109871A) + _counted(_counted(signed, _counted(), _counted()))
    pair = struct.pack("<Q", len(value)) + value
    size = struct.pack("<Q", len(pair) + 24)
    block = size + pair + size + b"APK Sig Block 42"
    tail = data[end : end + 16] + struct.pack("<I", start + len(block)) + data[end + 20 :]
    return data[:start] + block + data[start:end] + tail


def app(
    *inside: Tag, permissions: Sequence[str] = (), more: Mapping[str, bytes] | None = None
) -> bytes:
    """An ordinary app whose manifest has these parts as well."""
    body = tag("application", shown(".Main"), *inside, label="Example")
    listed = [tag("uses-sdk", targetSdkVersion=34), *asking(*permissions), body]
    return package(
        {"AndroidManifest.xml": manifest(*listed), "classes.dex": code(), **(more or {})}
    )

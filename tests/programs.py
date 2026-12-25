"""Builds small, harmless Windows programs. Their code is one instruction that returns."""

import struct
from collections.abc import Callable
from dataclasses import dataclass

ALIGN_FILE, ALIGN_MEMORY = 0x200, 0x1000
CODE, DATA, WRITABLE_CODE = 0x60000020, 0xC0000040, 0xE0000020
RETURN = b"\xc3"


def call(address: int, position: int) -> bytes:
    """Machine code that calls the function whose address is stored at ``address``.

    ``position`` is where in the code section this instruction starts.
    """
    return b"\xff\x15" + struct.pack("<i", address - (ALIGN_MEMORY + position + 6))


def spelled_out(text: bytes) -> bytes:
    """Machine code that puts ``text`` together on the stack, one letter at a time."""
    letters = b"".join(b"\xc6\x44\x24" + bytes([i + 32, c]) for i, c in enumerate(text + b"\x00"))
    return b"\x48\x81\xec\x88\x00\x00\x00" + letters + b"\x48\x8d\x4c\x24\x20"


LEAVE = b"\x48\x81\xc4\x88\x00\x00\x00" + RETURN


@dataclass
class Section:
    name: str
    content: bytes
    flags: int = DATA


def up(value: int, step: int) -> int:
    return -(-value // step) * step


def import_table(libraries: dict[str, list[str]], base: int) -> tuple[bytes, dict[str, int]]:
    """The import section for address ``base``, and where each function's address will be."""
    found = {}
    descriptors = bytearray(20 * (len(libraries) + 1))
    body = bytearray()

    def add(data: bytes) -> int:
        while len(body) % 8:
            body.append(0)
        body.extend(data)
        return base + len(descriptors) + len(body) - len(data)

    for number, (library, functions) in enumerate(libraries.items()):
        names = [add(b"\x00\x00" + function.encode() + b"\x00") for function in functions]
        table = struct.pack(f"<{len(names) + 1}Q", *names, 0)
        lookup, addresses, name = add(table), add(table), add(library.encode() + b"\x00")
        struct.pack_into("<5I", descriptors, 20 * number, lookup, 0, 0, name, addresses)
        found.update({function: addresses + 8 * i for i, function in enumerate(functions)})
    return bytes(descriptors + body), found


def resource_table(content: bytes, base: int, kind: int = 10) -> bytes:
    """One resource with type ``kind``, number 1 and language 1033."""
    levels = b""
    for level, number in enumerate((kind, 1, 1033)):
        last = level == 2
        following = 24 * (level + 1)
        levels += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        levels += struct.pack("<II", number, following if last else following | 0x80000000)
    entry = struct.pack("<IIII", base + 24 * 3 + 16, len(content), 0, 0)
    return levels + entry + content


def program(
    sections: list[Section] | None = None,
    imports: dict[str, list[str]] | None = None,
    resource: bytes | None = None,
    overlay: bytes = b"",
    entry: int | None = None,
    dotnet: bool = False,
    code: Callable[[dict[str, int]], bytes] | None = None,
) -> bytes:
    """A 64-bit Windows program. ``code`` gets the address of each import, and may use one page."""
    sections = [Section(".text", RETURN * 64, CODE), *(sections or [])]
    directories = [(0, 0)] * 16
    address = ALIGN_MEMORY
    for section in sections:
        address += up(max(len(section.content), 1), ALIGN_MEMORY)
    if imports:
        content, addresses = import_table(imports, address)
        if code:
            sections[0].content = code(addresses)
        sections.append(Section(".idata", content))
        directories[1] = (address, 20 * (len(imports) + 1))
        address += up(len(content), ALIGN_MEMORY)
    if resource is not None:
        content = resource_table(resource, address)
        sections.append(Section(".rsrc", content))
        directories[2] = (address, len(content))
        address += up(len(content), ALIGN_MEMORY)
    if dotnet:
        directories[14] = (ALIGN_MEMORY, 72)

    header_size = up(0x40 + 24 + 240 + 40 * len(sections), ALIGN_FILE)
    dos = b"MZ".ljust(60, b"\x00") + struct.pack("<I", 0x40)
    file_header = struct.pack("<HHIIIHH", 0x8664, len(sections), 0x5F000000, 0, 0, 240, 0x22)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        *(0x20B, 14, 0, ALIGN_FILE, 0, 0, ALIGN_MEMORY if entry is None else entry, ALIGN_MEMORY),
        *(0x140000000, ALIGN_MEMORY, ALIGN_FILE, 6, 0, 0, 0, 6, 0, 0, address, header_size, 0),
        *(3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16),
    ) + b"".join(struct.pack("<II", *directory) for directory in directories)

    headers = dos + b"PE\x00\x00" + file_header + optional
    body = b""
    address = ALIGN_MEMORY
    for section in sections:
        size = up(len(section.content), ALIGN_FILE)
        headers += struct.pack(
            "<8sIIIIIIHHI",
            *(section.name.encode(), max(len(section.content), 1), address, size),
            *(header_size + len(body), 0, 0, 0, 0, section.flags),
        )
        body += section.content.ljust(size, b"\x00")
        address += up(max(len(section.content), 1), ALIGN_MEMORY)
    return headers.ljust(header_size, b"\x00") + body + overlay

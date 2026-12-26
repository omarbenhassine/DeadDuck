"""Takes the source of macros out of a document, following Microsoft's MS-OVBA description.

Existing tools for this pull in a component under a licence DeadDuck cannot build on.
"""

import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

MAX_SOURCE = 16 * 1024 * 1024
START = re.compile(rb"\x01.[\xb0-\xbf]\x00Attribut", re.S)
VERSION, CODE_PAGE, NAME, STREAM, OFFSET = 0x09, 0x03, 0x19, 0x1A, 0x31


@dataclass(frozen=True)
class Macro:
    name: str
    source: str
    compiled: int = 0  # bytes of compiled code beside the source


def expand(data: bytes) -> bytes:
    """Undo the compression of macro source."""
    made = bytearray()
    if data[:1] != b"\x01":
        return b""
    at = 1
    while at + 2 <= len(data) and len(made) < MAX_SOURCE:
        header = int.from_bytes(data[at : at + 2], "little")
        end = min(at + (header & 0xFFF) + 3, len(data))
        at += 2
        if header >> 12 & 7 != 3:
            break
        if not header & 0x8000:
            made += data[at : at + 4096]
            at += 4096
            continue
        start = len(made)
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    made.append(data[at])
                    at += 1
                    continue
                pair = int.from_bytes(data[at : at + 2], "little")
                at += 2
                bits = max((len(made) - start - 1).bit_length(), 4)
                back, length = (pair >> (16 - bits)) + 1, (pair & (0xFFFF >> bits)) + 3
                if back > len(made) - start:
                    return bytes(made)
                for _ in range(length):
                    made.append(made[-back])
        at = end
    return bytes(made)


def macros(ole: Any) -> Iterator[Macro]:
    """Every macro module in an OLE file. Each project lies in a folder called VBA."""
    streams = ole.listdir()
    for path in streams:
        if len(path) > 1 and path[-1].lower() == "dir" and path[-2].lower() == "vba":
            folder = path[:-1]
            names = [p[-1] for p in streams if p[:-1] == folder and len(p) == len(path)]
            yield from _project(ole, folder, names)


def _project(ole: Any, folder: list[str], names: list[str]) -> Iterator[Macro]:
    encoding, modules = _directory(expand(ole.openstream([*folder, "dir"]).read()))
    known = {stream.lower() for _, stream, _ in modules}
    for name, stream, start in modules:
        actual = next((n for n in names if n.lower() == stream.lower()), None)
        if actual is None:
            continue
        data = ole.openstream([*folder, actual]).read()
        source = expand(data[start:]) if start < len(data) else b""
        if not source and (found := START.search(data)):
            source = expand(data[found.start() :])
        yield Macro(name, source.decode(encoding, "replace"), min(start, len(data)))
    for name in names:
        # The list of modules can be damaged, or leave one out on purpose.
        if name.lower() in known or name.lower() == "dir":
            continue
        data = ole.openstream([*folder, name]).read()
        if found := START.search(data):
            source = expand(data[found.start() :])
            yield Macro(name, source.decode(encoding, "replace"), found.start())


def _directory(data: bytes) -> tuple[str, list[tuple[str, str, int]]]:
    """The encoding, and each module's name, stream and where its source starts there."""
    encoding, name, stream = "cp1252", "", ""
    modules = []
    at = 0
    while at + 6 <= len(data):
        kind, size = struct.unpack_from("<HI", data, at)
        value = data[at + 6 : at + 6 + size]
        at += 6 + size + (2 if kind == VERSION else 0)
        if kind == CODE_PAGE and size == 2:
            encoding = _encoding(int.from_bytes(value, "little"))
        elif kind == NAME:
            name = value.decode(encoding, "replace")
        elif kind == STREAM:
            stream = value.decode(encoding, "replace")
        elif kind == OFFSET and size == 4:
            modules.append((name or stream, stream or name, int.from_bytes(value, "little")))
            name = stream = ""
    return encoding, modules


def _encoding(page: int) -> str:
    name = {10000: "mac-roman", 65001: "utf-8"}.get(page, f"cp{page}")
    try:
        b"".decode(name)
    except LookupError:
        return "cp1252"
    return name


@dataclass(frozen=True)
class Sign:
    claim: str
    severity: str
    confidence: str
    attack: tuple[str, ...]


BY_ITSELF = re.compile(
    r"^[ \t]*(?:(?:Public|Private|Static)[ \t]+)*(?:Sub|Function)[ \t]+(?P<name>"
    r"Auto_?(?:Open|Exec|Close|Exit|New)|Document_?(?:Open|Close|New|BeforeClose)"
    r"|Workbook_(?:Open|Activate|BeforeClose|WindowActivate)|Worksheet_Activate"
    r"|App_(?:Document|Workbook)Open|\w+_(?:Layout|Painted|GotFocus|MouseMove|onLoad\w*)"
    r"|\w+_BeforeNavigate2)\b",
    re.I | re.M,
)
STARTS = re.compile(
    r"(?m:^|[=:(]|\bThen|\bCall)[ \t]*(?:VBA\.)?Shell[ (]|\bWScript\.Shell\b|\bShell\.Application\b"
    r"|\bWin32_Process\b|\bwinmgmts:|\.ShellExecute\b|\bShellExecute[AW]?\b"
    r"|\bpowershell\b|\bcmd(?:\.exe)?[ \t]+/c|\bmshta\b|\bCreateProcess[AW]?\b"
    r"|\bSchedule\.Service\b",
    re.I,
)
FETCHES = re.compile(
    r"\bURLDownloadToFile|\b(?:MSXML2|Microsoft)\.(?:Server)?XMLHTTP|\bWinHttpRequest\b"
    r"|\bInternetOpenUrl|\bInternetExplorer\.Application\b",
    re.I,
)
MEMORY = re.compile(
    r"\bDeclare\b[^\r\n]*\b(?:VirtualAlloc(?:Ex)?|VirtualProtect|RtlMoveMemory|CreateThread"
    r"|CreateRemoteThread|WriteProcessMemory|EnumSystemLocales\w|QueueUserAPC)\b",
    re.I,
)
SELF_CHANGE = re.compile(r"\bVBProject\.VBComponents\b|\\Security\\AccessVBOM\b", re.I)


def judge(found: list[Macro]) -> Iterator[Sign]:
    """What the macros as a whole do. Each module is judged on its own as a script too."""
    text = "\n".join(macro.source for macro in found)
    alone = BY_ITSELF.search(text)
    memory = {match.group().rpartition(" ")[2].lower() for match in MEMORY.finditer(text)}
    starts, fetches = STARTS.search(text), FETCHES.search(text)
    if alone:
        yield Sign(f"Macro runs by itself ({alone['name']})", "medium", "medium", ("T1204.002",))
    if starts and fetches:
        yield Sign(
            "Macro downloads something and can start programs",
            "high",
            "medium",
            ("T1105", "T1059.005"),
        )
    elif starts:
        yield Sign(
            f"Macro starts other programs ({starts.group().strip(' (=:')})",
            "high" if alone else "medium",
            "medium",
            ("T1059.005", "T1106"),
        )
    elif fetches:
        yield Sign("Macro gets something from the internet", "medium", "medium", ("T1105",))
    if len(memory) > 1:
        yield Sign("Macro places code directly in memory", "high", "medium", ("T1055", "T1059.005"))
    if SELF_CHANGE.search(text):
        yield Sign(
            "Macro changes macros, or the setting that protects them",
            "medium",
            "medium",
            ("T1112",),
        )
    for macro in found:
        if macro.compiled > 2000 and not macro.source.strip():
            yield Sign(
                f"Source of the macro {macro.name} was removed, but its compiled code is there",
                "high",
                "medium",
                ("T1564.007",),
            )
            return

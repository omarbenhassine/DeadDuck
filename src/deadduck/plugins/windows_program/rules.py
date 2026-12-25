"""What combinations of Windows functions, section names and contents suggest."""

import math
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class Behaviour:
    claim: str
    severity: str
    confidence: str
    attack: tuple[str, ...]
    needs: tuple[frozenset[str], ...]  # at least one function from every group


def group(*names: str) -> frozenset[str]:
    return frozenset(names)


WRITE_OTHER = group("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory")
# One function alone proves little, since ordinary programs use nearly all of them.
BEHAVIOURS = [
    Behaviour(
        "Can put code into another program and run it there",
        "medium",
        "medium",
        ("T1055",),
        (
            WRITE_OTHER,
            group("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx")
            | group("RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread"),
        ),
    ),
    Behaviour(
        "Can replace a started program's code with its own",
        "medium",
        "medium",
        ("T1055.012",),
        (
            WRITE_OTHER,
            group("SetThreadContext", "Wow64SetThreadContext", "NtSetContextThread"),
            group("ResumeThread", "NtResumeThread"),
        ),
    ),
    Behaviour(
        "Can record what is typed in other programs",
        "medium",
        "low",
        ("T1056.001",),
        (
            group("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"),
            group("GetKeyNameTextA", "GetKeyNameTextW", "GetKeyboardState", "ToUnicode")
            | group("ToUnicodeEx", "ToAscii"),
            group("GetForegroundWindow", "GetWindowTextA", "GetWindowTextW"),
        ),
    ),
    Behaviour(
        "Can download a file straight to disk",
        "medium",
        "medium",
        ("T1105",),
        (group("URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileW"),),
    ),
    Behaviour(
        "Can install a Windows service",
        "low",
        "medium",
        ("T1543.003",),
        (group("CreateServiceA", "CreateServiceW"),),
    ),
    Behaviour(
        "Can read the memory of the program that holds Windows passwords",
        "medium",
        "low",
        ("T1003.001",),
        (
            group("MiniDumpWriteDump"),
            group("OpenProcess", "NtOpenProcess"),
            group("AdjustTokenPrivileges"),
        ),
    ),
]
FIND_AT_RUN_TIME = group("GetProcAddress", "LdrGetProcedureAddress")
LOAD_AT_RUN_TIME = group(
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetModuleHandleA"
)

PACKERS = {
    "UPX": ("UPX0", "UPX1", "UPX2"),
    "ASPack": (".aspack", ".adata"),
    "Themida": (".themida", ".winlice"),
    "VMProtect": (".vmp0", ".vmp1", ".vmp2"),
    "MPRESS": (".MPRESS1", ".MPRESS2"),
    "PECompact": ("PEC2", "PEC2TO", "PEC2MO"),
    "Enigma": (".enigma1", ".enigma2"),
    "Petite": (".petite",),
    "FSG": ("FSG!",),
    "NsPack": (".nsp0", ".nsp1", "nsp0", "nsp1"),
}
EMBEDDED = [
    (b"MZ", "exe"),
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"MSCF\x00\x00\x00\x00", "cab"),
    (b"\x1f\x8b\x08", "gz"),
    (b"%PDF-", "pdf"),
    (b"\xd0\xcf\x11\xe0", "ole"),
]


def behaviours(functions: set[str]) -> Iterator[tuple[Behaviour, list[str]]]:
    """Each behaviour these functions allow, with the functions that show it."""
    for behaviour in BEHAVIOURS:
        matches = [sorted(names & functions) for names in behaviour.needs]
        if all(matches):
            yield behaviour, [names[0] for names in matches]


def packer(section: str) -> str | None:
    return next((name for name, sections in PACKERS.items() if section in sections), None)


def embedded_kind(content: bytes) -> str | None:
    if content[:2] == b"MZ" and b"PE\x00\x00" not in content[:4096]:
        return None
    return next((kind for start, kind in EMBEDDED if content.startswith(start)), None)


def entropy(content: bytes) -> float:
    if not content:
        return 0.0
    shares = [count / len(content) for count in Counter(content).values()]
    return round(abs(sum(share * math.log2(share) for share in shares)), 2)

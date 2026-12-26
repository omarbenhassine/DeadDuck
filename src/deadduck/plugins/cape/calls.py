"""Which of the calls that CAPE recorded are worth an event, and what each one means.

CAPE notes every call to Windows that its monitor sees, often millions. Most only read something.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple


class Meaning(NamedTuple):
    kind: str
    action: str
    target: str  # the argument that says what the call was about
    detail: Mapping[str, str] = {}  # more arguments worth keeping, by the name they get
    even_failed: bool = False


@dataclass
class Call:
    """One call that matters. The rest are dropped while the report is read, to save memory."""

    kind: str
    action: str
    target: str
    when: str
    number: int | None  # CAPE's own, which its signatures refer to
    detail: dict[str, str] = field(default_factory=dict)


_CONNECT = Meaning("network", "connect", "ip", {"port": "port"}, even_failed=True)
_SERVER = Meaning("network", "connect", "ServerName", {"port": "ServerPort"}, even_failed=True)
_LOOK_UP = Meaning("network", "look-up", "Name", even_failed=True)
_LOOK_UP_NODE = Meaning("network", "look-up", "NodeName", even_failed=True)
_DOWNLOAD = Meaning("network", "download", "URL", {"file": "FileName"}, even_failed=True)
_LAUNCH = {"program": "ApplicationName", "pid": "ProcessId"}
_INJECT = Meaning("process", "inject", "ProcessId")

MEANINGS = {
    # Started programs. The program's path stands in when there is no command line.
    "CreateProcessInternalW": Meaning("process", "launch", "CommandLine", _LAUNCH),
    "CreateProcessWithLogonW": Meaning("process", "launch", "CommandLine", _LAUNCH),
    "CreateProcessWithTokenW": Meaning("process", "launch", "CommandLine", _LAUNCH),
    "ShellExecuteExW": Meaning("process", "launch", "FilePath", {"arguments": "Parameters"}),
    # Code started inside another process.
    "CreateRemoteThread": _INJECT,
    "CreateRemoteThreadEx": _INJECT,
    "NtCreateThreadEx": _INJECT,
    "NtQueueApcThread": _INJECT,
    "NtQueueApcThreadEx": _INJECT,
    "NtSetContextThread": _INJECT,
    "RtlCreateUserThread": _INJECT,
    # Files
    "NtWriteFile": Meaning("file", "write", "HandleName"),
    "NtDeleteFile": Meaning("file", "delete", "FileName"),
    "DeleteFileA": Meaning("file", "delete", "FileName"),
    "DeleteFileW": Meaning("file", "delete", "FileName"),
    "CopyFileA": Meaning("file", "copy", "NewFileName", {"from": "ExistingFileName"}),
    "CopyFileW": Meaning("file", "copy", "NewFileName", {"from": "ExistingFileName"}),
    "CopyFileExW": Meaning("file", "copy", "NewFileName", {"from": "ExistingFileName"}),
    "MoveFileWithProgressW": Meaning("file", "move", "NewFileName", {"from": "ExistingFileName"}),
    # Registry
    "RegSetValueExA": Meaning("registry", "write", "FullName", {"data": "Buffer"}),
    "RegSetValueExW": Meaning("registry", "write", "FullName", {"data": "Buffer"}),
    "NtSetValueKey": Meaning("registry", "write", "FullName", {"data": "Buffer"}),
    "RegDeleteKeyA": Meaning("registry", "delete", "FullName"),
    "RegDeleteKeyW": Meaning("registry", "delete", "FullName"),
    "RegDeleteValueA": Meaning("registry", "delete", "FullName"),
    "RegDeleteValueW": Meaning("registry", "delete", "FullName"),
    "NtDeleteValueKey": Meaning("registry", "delete", "FullName"),
    # Network
    "connect": _CONNECT,
    "ConnectEx": _CONNECT,
    "WSAConnect": _CONNECT,
    "InternetConnectA": _SERVER,
    "InternetConnectW": _SERVER,
    "WinHttpConnect": _SERVER,
    "InternetOpenUrlA": Meaning("network", "request", "URL", even_failed=True),
    "InternetOpenUrlW": Meaning("network", "request", "URL", even_failed=True),
    "URLDownloadToFileW": _DOWNLOAD,
    "URLDownloadToCacheFileW": Meaning("network", "download", "URL", even_failed=True),
    "DnsQuery_A": _LOOK_UP,
    "DnsQuery_W": _LOOK_UP,
    "DnsQuery_UTF8": _LOOK_UP,
    "GetAddrInfoExW": _LOOK_UP,
    "GetAddrInfoW": _LOOK_UP_NODE,
    "getaddrinfo": _LOOK_UP_NODE,
    # The operating system
    "CreateServiceA": Meaning(
        "system", "create-service", "ServiceName", {"command": "BinaryPathName"}
    ),
    "CreateServiceW": Meaning(
        "system", "create-service", "ServiceName", {"command": "BinaryPathName"}
    ),
    "StartServiceA": Meaning("system", "start-service", "ServiceName"),
    "StartServiceW": Meaning("system", "start-service", "ServiceName"),
    "DeleteService": Meaning("system", "delete-service", "ServiceName"),
    "NtDelayExecution": Meaning("system", "sleep", "Milliseconds", {"sandbox": "Status"}),
    "NtCreateMutant": Meaning("system", "create-mutex", "MutexName"),
}
LONG_SLEEP = 30_000  # milliseconds; from here on, CAPE tries to cut a sleep short
# Reading and drawing go through the same calls as files, and say nothing.
DEVICES = re.compile(r"^(?:\\Device\\(?!Harddisk|Mup)|\\\\\.\\|\\\?\?\\(?!\w:|UNC)|<)", re.I)


def as_text(value: Any, longest: int = 4000) -> str:
    """A text or number of the report as text. Anything else is an empty text."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return ""
    if isinstance(value, int) and value.bit_length() > 64:
        return ""
    return str(value).strip("\x00 ")[:longest]


def with_port(address: str, port: str) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def lighter(row: dict[str, Any]) -> Any:
    """Called for every object while the report is read: keeps calls that matter, small."""
    if "api" not in row or "arguments" not in row:
        return row
    api, given = row["api"], row["arguments"]
    meaning = MEANINGS.get(api) if isinstance(api, str) else None
    if meaning is None or not isinstance(given, list):
        return None
    failed = row.get("status") is not True
    if failed and not meaning.even_failed:
        return None
    arguments = {
        name: item.get("value")
        for item in given
        if isinstance(item, dict) and isinstance(name := item.get("name"), str)
    }
    detail = {
        name: value
        for name, argument in meaning.detail.items()
        if (value := as_text(arguments.get(argument), 1000))
    }
    target = as_text(arguments.get(meaning.target)) or detail.pop("program", "")
    if not target or (meaning.kind == "file" and DEVICES.match(target)):
        return None
    if meaning.action == "sleep":
        if not target.isdecimal() or len(target) > 12 or int(target) < LONG_SLEEP:
            return None
        target = f"{int(target) // 1000} seconds"
    if meaning.action == "connect" and (port := detail.pop("port", "")):
        target = with_port(target, port)
    if failed:
        detail["result"] = "failed"
    number = row.get("id")
    return Call(
        meaning.kind,
        meaning.action,
        target,
        as_text(row.get("timestamp"), 40),
        number if type(number) is int else None,
        detail,
    )

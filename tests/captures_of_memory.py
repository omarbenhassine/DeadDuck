"""Builds small results of Volatility with made-up processes."""

import json
from typing import Any

HOME = "C:\\Windows\\System32\\"
PARTS = [
    *("pstree", "cmdline", "netscan", "malware.malfind", "malware.hollowprocesses"),
    *("malware.psxview", "malware.processghosting"),
]


def process(pid: int, name: str, *children: dict[str, Any], **more: Any) -> dict[str, Any]:
    row = {"PID": pid, "ImageFileName": name, "Path": HOME + name, "Cmd": None, "Audit": None}
    started = f"2026-12-26T10:00:{pid % 60:02}+00:00"
    return {**row, "CreateTime": started, "__children": list(children), **more}


def windows(*more: dict[str, Any]) -> list[dict[str, Any]]:
    service = process(30, "svchost.exe", Cmd=HOME + "svchost.exe -k netsvcs")
    services = process(20, "services.exe", service)
    return [process(10, "wininit.exe", services, process(21, "lsass.exe")), *more]


def results(**parts: list[dict[str, Any]]) -> bytes:
    """An underscore in a name stands for a full stop. A part that is not given is empty."""
    given = {name.replace("_", "."): rows for name, rows in parts.items()}
    lines = []
    for name in PARTS:
        lines += [{"volatility": name}, *given.get(name, []), {"finished": name}]
    return b"".join(json.dumps(line).encode() + b"\n\n" for line in lines)


def infected() -> bytes:
    """A document that started PowerShell, with a program hidden in it."""
    shell = process(50, "powershell.exe", Cmd="powershell -w hidden -enc SQBFAFgA")
    line = {"ForeignAddr": "8.8.4.4", "ForeignPort": 443, "PID": 50, "Owner": "powershell.exe"}
    code = {"PID": 50, "Process": "powershell.exe", "Hexdump": "4d 5a 90 00"}
    return results(
        pstree=windows(process(40, "WINWORD.EXE", shell)),
        netscan=[{**line, "State": "ESTABLISHED"}, {**line, "ForeignAddr": "10.0.0.1"}],
        malware_malfind=[code],
    )

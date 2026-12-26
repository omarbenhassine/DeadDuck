"""Reads what Volatility 3 found in a memory capture of Windows.

DeadDuck does not run Volatility. docs/memory.md says how the analyst makes this file: the results
of several of its plugins, one row of JSON on each line, with a line before and after each plugin.
The captured computer may have been under the control of malware, so nothing here is trusted.
"""

import ipaddress
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import deadduck_plugin
from deadduck_plugin import SAMPLE, Result, offset

MB = 1024 * 1024
LARGEST = 256 * MB
LONGEST_LINE = 64 * MB  # all processes below one stand on its line
MAX_EVENTS = 9_000
MAX_PLACES = 5
MAX_NAMED = 100  # findings about single processes
MAX_INDICATORS = 2_000
WANTED = {
    "pstree": "processes",
    "cmdline": "command lines",
    "netscan": "network connections",
    "malware.malfind": "hidden code",
    "malware.hollowprocesses": "replaced programs",
    "malware.psxview": "hidden processes",
    "malware.processghosting": "programs without a file",
}
# Parts of Windows that always have the same parent. Names end after 14 characters in memory.
PARENTS = {
    "svchost.exe": ("services.exe", "msmpeng.exe"),
    "lsass.exe": ("wininit.exe",),
    "services.exe": ("wininit.exe",),
    "smss.exe": ("system", "smss.exe"),
    "spoolsv.exe": ("services.exe",),
    "taskhostw.exe": ("svchost.exe",),
}
SYSTEM = {*PARENTS, "csrss.exe", "wininit.exe", "winlogon.exe", "dwm.exe"}
AT_HOME = re.compile(
    r"^(?:[a-z]:\\windows|\\systemroot|%systemroot%)\\(?:system32|syswow64)\\", re.I
)
DOCUMENTS = re.compile(r"^(?:winword|excel|powerpnt|outlook|onenote|acrord32|acrobat)\.exe$", re.I)
RUNS_CODE = re.compile(
    r"^(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.ex", re.I
)
SHELL = re.compile(
    r"\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\b", re.I
)


def as_text(value: Any, longest: int = 4000) -> str:
    if isinstance(value, bool) or not isinstance(value, str | int):
        return ""
    if isinstance(value, int) and value.bit_length() > 64:
        return ""
    return str(value).strip("\x00 ")[:longest]


def moment(value: Any) -> int | None:
    """Milliseconds since 1970."""
    try:
        return int(datetime.fromisoformat(as_text(value, 40)).timestamp() * 1000)
    except (ValueError, OverflowError, OSError):
        return None


@dataclass
class Process:
    number: int
    pid: str
    name: str
    path: str
    command: str
    start: int | None
    parent: "Process | None"
    event: int = -1


@dataclass
class Row:
    values: dict[str, Any]
    place: dict[str, Any]  # its line in the file, as evidence

    def text(self, name: str, longest: int = 4000) -> str:
        return as_text(self.values.get(name), longest)

    def who(self) -> str:
        return f"{self.text('Process', 100) or 'a process'} ({self.text('PID', 20)})"


@dataclass
class Capture:
    result: Result = field(default_factory=Result)
    rows: dict[str, list[Row]] = field(default_factory=dict)
    finished: set[str] = field(default_factory=set)
    damaged: int = 0
    processes: list[Process] = field(default_factory=list)
    by_pid: dict[str, Process] = field(default_factory=dict)
    found: int = 0

    def read(self, lines: Iterator[bytes]) -> None:
        start, now = 0, ""
        for line in lines:
            place, start = offset(start, max(len(line.rstrip()), 1)), start + len(line)
            if not line.strip():
                continue
            try:
                row = json.loads(line) if len(line) <= LONGEST_LINE else None
            except (ValueError, RecursionError):
                row = None
            if not isinstance(row, dict):
                self.damaged += 1
            elif name := as_text(row.get("volatility"), 100):
                now = name.removeprefix("windows.")
                self.rows.setdefault(now, [])
            elif name := as_text(row.get("finished"), 100):
                self.finished.add(name.removeprefix("windows."))
            elif now:
                self.rows[now].append(Row(row, place))
        self.judge()

    def judge(self) -> None:
        self.result.facts["rows"] = {
            name: len(rows) for name, rows in self.rows.items() if name in WANTED
        }
        if missing := [what for name, what in WANTED.items() if name not in self.finished]:
            self.result.incomplete(f"Volatility gave no complete list of {', '.join(missing)}")
        if self.damaged:
            self.result.incomplete(f"{self.damaged} lines could not be read")
        self.list_processes()
        checks: list[Callable[[], None]] = [
            *(self.strange_parents, self.strange_places, self.documents),
            *(self.hidden_code, self.replaced, self.ghosts, self.hidden, self.network),
        ]
        for check in checks:
            check()
        self.commands()

    def say(
        self, claim: str, level: str, confidence: str, places: list[dict[str, Any]], *attack: str
    ) -> None:
        self.found += 1
        if self.found == MAX_NAMED + 1:
            self.result.incomplete(f"only the first {MAX_NAMED} findings were kept")
        if self.found <= MAX_NAMED:
            self.result.finding(claim, level, confidence, places[:MAX_PLACES], attack)

    # Processes

    def list_processes(self) -> None:
        commands = {row.text("PID", 20): row.text("Args") for row in self.rows.get("cmdline", [])}
        # A list of what is left instead of recursion, because a hostile tree can be deep.
        waiting: list[tuple[Any, Process | None]] = [
            (row.values, None) for row in reversed(self.rows.get("pstree", []))
        ]
        while waiting:
            row, parent = waiting.pop()
            if not isinstance(row, dict):
                continue
            pid = as_text(row.get("PID"), 20)
            process = Process(
                number=len(self.processes) + 1,
                pid=pid,
                name=as_text(row.get("ImageFileName"), 100),
                path=as_text(row.get("Path"), 1000) or as_text(row.get("Audit"), 1000),
                command=as_text(row.get("Cmd")) or commands.get(pid, ""),
                start=moment(row.get("CreateTime")),
                parent=parent,
            )
            self.processes.append(process)
            self.by_pid[pid] = process
            children = row.get("__children")
            if isinstance(children, list):
                waiting += [(child, process) for child in reversed(children)]
        first = min((p.start for p in self.processes if p.start is not None), default=0)
        if len(self.processes) > MAX_EVENTS:
            total = len(self.processes)
            self.result.incomplete(f"only {MAX_EVENTS} of {total} processes were kept")
            self.processes = self.processes[:MAX_EVENTS]
        for process in self.processes:
            detail = {"name": process.name, "image": process.path, "pid": process.pid}
            process.event = self.result.event(
                "process",
                "start",
                process.command or process.path or process.name or "unknown",
                time=None if process.start is None else process.start - first,
                process=process.number,
                parent=process.parent.number if process.parent else None,
                detail={key: value for key, value in detail.items() if value},
            )

    def strange_parents(self) -> None:
        for process in self.processes:
            usual = PARENTS.get(process.name.lower())
            if usual and process.parent and process.parent.name.lower() not in usual:
                places = [deadduck_plugin.event(p.event) for p in (process, process.parent)]
                claim = f"{process.name} was started by {process.parent.name}, not by Windows"
                self.say(claim, "medium", "medium", places, "T1036.009")

    def strange_places(self) -> None:
        for process in self.processes:
            path = process.path
            if process.name.lower() in SYSTEM and ":\\" in path and not AT_HOME.search(path):
                claim = f"{process.name} is named like a part of Windows, but runs from elsewhere"
                place = [deadduck_plugin.event(process.event)]
                self.say(claim, "high", "medium", place, "T1036.005")

    def documents(self) -> None:
        for process in self.processes:
            parent = process.parent
            if parent and DOCUMENTS.search(parent.name) and RUNS_CODE.search(process.name):
                places = [deadduck_plugin.event(p.event) for p in (process, parent)]
                claim = f"{parent.name} started {process.name}"
                self.say(claim, "medium", "medium", places, "T1204.002")

    # Memory

    def hidden_code(self) -> None:
        plain = []
        for row in self.rows.get("malware.malfind", []):
            if row.text("Hexdump", 200).lower().startswith("4d 5a"):
                claim = f"A program is hidden in the memory of {row.who()}"
                self.say(claim, "high", "medium", [row.place], "T1055")
            else:
                plain.append(row)
        if plain:
            where = ", ".join(dict.fromkeys(row.who() for row in plain[:MAX_PLACES]))
            claim = f"Memory that can be both changed and run, as browsers also have it: {where}"
            self.say(claim, "low", "low", [row.place for row in plain], "T1055")

    def replaced(self) -> None:
        for row in self.rows.get("malware.hollowprocesses", []):
            claim = f"Another program took the place of {row.who()}"
            self.say(claim, "high", "medium", [row.place], "T1055.012")

    def ghosts(self) -> None:
        for row in self.rows.get("malware.processghosting", []):
            claim = f"{row.who()} runs from a file that was deleted before it started"
            self.say(claim, "high", "medium", [row.place], "T1055")

    def hidden(self) -> None:
        for row in self.rows.get("malware.psxview", []):
            values = row.values
            ended = row.text("Exit Time") not in ("", "None", "N/A")
            if values.get("pslist") is False and values.get("thrdscan") is True and not ended:
                name = f"{row.text('Name', 100) or 'A process'} ({row.text('PID', 20)})"
                claim = f"{name} runs, but is missing from the list that Windows keeps"
                self.say(claim, "medium", "medium", [row.place], "T1014")

    # Network and commands

    def network(self) -> None:
        seen: set[tuple[str, str, str]] = set()
        addresses: set[str] = set()
        left = MAX_EVENTS + 900 - len(self.processes)
        for row in self.rows.get("netscan", []):
            address, port = row.text("ForeignAddr", 60), row.text("ForeignPort", 10)
            key = (address, port, row.text("PID", 20))
            if not is_public(address) or key in seen:
                continue
            seen.add(key)
            if len(seen) > left:
                self.result.incomplete(f"only {left} connections were kept")
                break
            process = self.by_pid.get(key[2])
            target = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
            detail = {"state": row.text("State", 30), "owner": row.text("Owner", 100)}
            self.result.event(
                "network",
                "connect",
                target,
                process=process.number if process else None,
                detail={name: value for name, value in detail.items() if value},
            )
            if address not in addresses and len(addresses) < MAX_INDICATORS:
                addresses.add(address)
                self.result.indicator(
                    "ip", address, f"connection of {detail['owner'] or 'unknown'}"
                )

    def commands(self) -> None:
        """Command lines that start scripts become a file, so that the script checks see them."""
        lines = dict.fromkeys(p.command for p in self.processes if SHELL.search(p.command))
        if lines:
            text = "\r\n".join(" ".join(line.split()) for line in lines) + "\r\n"
            self.result.new_file("commands.cmd", "decoded").write_text(
                text, encoding="utf-8", errors="replace"
            )


def is_public(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def main() -> None:
    capture = Capture()
    if SAMPLE.stat().st_size > LARGEST:
        capture.result.incomplete(f"the results are larger than {LARGEST // MB} MB")
    else:
        with SAMPLE.open("rb") as file:
            capture.read(iter(lambda: file.readline(LONGEST_LINE + 1), b""))
    capture.result.save()


if __name__ == "__main__":
    main()

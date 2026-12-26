"""Reads what Tracee recorded while a Linux program ran: one event of JSON on each line.

The recording is as hostile as the sample, which could write to it and chose most of its texts.
"""

import ipaddress
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import deadduck_plugin
from deadduck_plugin import SAMPLE, Result, offset

MB = 1024 * 1024
LARGEST = 256 * MB
LONGEST_LINE = MB
MAX_EVENTS = 9_000
MAX_KEPT = 200_000  # while reading, before the most telling ones are chosen
MAX_INDICATORS = 2_000
MAX_PLACES = 5  # events to show for each finding
FIRST = ("process", "network", "system", "file")  # what to keep if there is too much
SHA256 = re.compile(r"[0-9a-f]{64}")
NAMES = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\.?", re.I)
NOT_NAMES = re.compile(r"\.(?:arpa|local|lan|home|internal)\.?$|^localhost\b", re.I)
IN_MEMORY = ("memfd:", "/memfd:", "/dev/shm/", "/run/shm/")  # noqa: S108 - names to look for
SHELL = re.compile(r"(?:^|/)(?:ba|da|z|k|a)?sh$")
SOCKET = 0o140000
ELF = "f0VM"  # how the start of a program looks in base64

# Places that start a program again later. The last one starts it inside every other program.
STARTERS = [
    (r"/etc/cron|/var/spool/cron|/etc/anacrontab", "Changes scheduled jobs", "T1053.003"),
    (r"(?:/etc|/usr/lib|/lib|/run)/systemd/|/\.config/systemd/", "Changes services", "T1543.002"),
    (r"/etc/(?:rc\.|init\.d/|rc\d?\.d/|profile|bash\.bashrc)", "Changes start-up", "T1037.004"),
    (r"/\.(?:bashrc|bash_profile|profile|zshrc)$", "Changes what a shell runs first", "T1546.004"),
    (r"/\.ssh/authorized_keys", "Changes who may sign in with a key", "T1098.004"),
    (r"/etc/(?:passwd|shadow|sudoers)", "Changes accounts or their rights", "T1098"),
    (r"/etc/ld\.so\.preload", "Loads itself into every program", "T1574.006"),
]
STARTER = [(re.compile(pattern), claim, attack) for pattern, claim, attack in STARTERS]


def as_text(value: Any, longest: int = 4000) -> str:
    """A text or number of the recording as text. Anything else is an empty text."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return ""
    if isinstance(value, int) and value.bit_length() > 64:
        return ""
    return str(value).strip("\x00 ")[:longest]


def number(value: Any) -> int | None:
    return value if type(value) is int and value.bit_length() <= 63 else None


def table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


@dataclass
class Act:
    """An event before it has a number."""

    time: int
    kind: str
    action: str
    target: str
    process: int | None
    parent: int | None = None
    detail: dict[str, str] = field(default_factory=dict)
    number: int = -1


class Recording:
    def __init__(self) -> None:
        self.result = Result()
        self.acts: list[Act] = []
        self.seen: dict[tuple[int | None, str, str], Act] = {}
        self.running: dict[int, int] = {}  # our number of the program that a process runs
        self.parents: dict[int, int] = {}
        self.starts = 0
        self.about: dict[str, Any] = {}
        self.first: int | None = None
        self.damaged = 0
        self.dropped = 0
        self.sample: set[str] = set()  # the paths of the first program
        self.written: dict[str, Act] = {}  # the last event that made each file
        self.found: dict[str, tuple[str, str, str, list[Act]]] = {}
        self.indicators: set[tuple[str, str]] = set()

    def read(self, lines: Iterator[bytes]) -> None:
        for place, line in enumerate(lines):
            try:
                row = json.loads(line) if len(line) <= LONGEST_LINE else None
            except (ValueError, RecursionError):
                row = None
            if not isinstance(row, dict):
                self.damaged += 1
            elif place == 0 and "deadduck_recording" in row:
                self.about = row
            elif isinstance(name := row.get("eventName"), str):
                self.event(name, row)
        self.finish()

    def event(self, name: str, row: dict[str, Any]) -> None:
        read: Callable[[_Event], None] | None = getattr(self, f"on_{name}", None)
        when, process = number(row.get("timestamp")), number(row.get("hostProcessId"))
        if read is None or when is None or process is None:
            return
        self.first = when if self.first is None else min(self.first, when)
        given = row.get("args")
        arguments = {
            key: item.get("value")
            for item in (given if isinstance(given, list) else [])
            if isinstance(item, dict) and isinstance(key := item.get("name"), str)
        }
        parent = number(row.get("hostParentProcessId"))
        if parent is not None:
            self.parents.setdefault(process, parent)
        failed = (number(row.get("returnValue")) or 0) < 0
        read(_Event(when, process, as_text(row.get("processName"), 100), failed, arguments))

    def owner(self, process: int) -> int | None:
        """The program that a process runs. One that never started its own runs its parent's."""
        for _ in range(100):
            if process in self.running:
                return self.running[process]
            if process not in self.parents:
                return None
            process = self.parents[process]
        return None

    def note(self, event: "_Event", kind: str, action: str, target: str, **detail: str) -> Act:
        """Keep an event. The same thing done again is counted, and not listed twice."""
        process = self.owner(event.process)
        key = (process, action, target)
        if event.failed:
            detail["result"] = "failed"
        act = self.seen.get(key)
        if act is None:
            kept = {name: value for name, value in detail.items() if value}
            act = Act(event.time, kind, action, target or "unknown", process, None, kept)
            if len(self.acts) < MAX_KEPT:
                self.acts.append(act)
                self.seen[key] = act
            else:
                self.dropped += 1
        else:
            act.detail["times"] = str(int(act.detail.get("times", "1")) + 1)
        return act

    def claim(self, act: Act, claim: str, severity: str, confidence: str, attack: str = "") -> None:
        acts = self.found.setdefault(claim, (severity, confidence, attack, []))[3]
        if act not in acts:
            acts.append(act)

    # Processes

    def on_sched_process_fork(self, event: "_Event") -> None:
        child = number(event.arguments.get("child_pid"))
        thread = number(event.arguments.get("child_tid"))
        if child is not None and child == thread:  # and not only another thread
            self.running.pop(child, None)  # the number may have belonged to an earlier process
            self.parents[child] = event.process

    def on_sched_process_exec(self, event: "_Event") -> None:
        path = event.text("pathname") or event.text("cmdpath")
        given = event.arguments.get("argv")
        words = [as_text(word, 1000) for word in given] if isinstance(given, list) else []
        command = " ".join(words)[:4000]
        before = self.owner(event.process)
        self.starts += 1
        self.running[event.process] = self.starts
        if self.starts == 1:
            self.sample = {path, event.text("cmdpath")} - {""}
        name = path.rpartition("/")[2][:300]
        detail = {"name": name, "image": path, "pid": str(event.process)}
        act = Act(event.time, "process", "start", command or path or "unknown", self.starts, before)
        act.detail = {key: value for key, value in detail.items() if value}
        self.acts.append(act)
        if path.startswith(IN_MEMORY):
            self.claim(act, "Runs a program that exists only in memory", "high", "medium", "T1620")
        elif written := next((self.written[p] for p in (path, *words) if p in self.written), None):
            said = "Runs a program that it wrote itself"
            self.claim(written, said, "medium", "medium")
            self.claim(act, said, "medium", "medium")
        if SHELL.search(path) and event.is_socket("stdin_type"):
            self.claim(act, "Connects a command line to the network", "high", "high", "T1059.004")

    def on_process_execute_failed(self, event: "_Event") -> None:
        event.failed = True
        self.note(event, "process", "launch", event.text("pathname"))

    def on_ptrace(self, event: "_Event") -> None:
        request, other = event.text("request"), number(event.arguments.get("pid"))
        if request in ("PTRACE_TRACEME", "0"):
            act = self.note(event, "system", "trace-itself", event.name)
            self.claim(act, "Checks whether a debugger is watching", "low", "low", "T1622")
        elif request in ("PTRACE_POKETEXT", "PTRACE_POKEDATA", "PTRACE_SETREGS", "4", "5", "13"):
            self.inject(event, other)

    def on_process_vm_writev(self, event: "_Event") -> None:
        self.inject(event, number(event.arguments.get("pid")))

    def inject(self, event: "_Event", other: int | None) -> None:
        if other in (None, event.process) or event.failed:
            return
        into = {"into": str(self.running[other])} if other in self.running else {}
        act = self.note(event, "process", "inject", f"process {other}", **into)
        self.claim(act, "Writes into the memory of another process", "medium", "medium", "T1055")

    # Files

    def on_file_modification(self, event: "_Event") -> None:
        self.wrote(event, event.text("file_path"))

    def on_magic_write(self, event: "_Event") -> None:
        path = event.text("pathname")
        self.wrote(event, path, program=event.text("bytes").startswith(ELF))

    def wrote(self, event: "_Event", path: str, *, program: bool = False) -> None:
        if not path.startswith("/") or path.startswith(("/dev/null", "/dev/tty", "/dev/pts/")):
            return
        act = self.note(event, "file", "write", path)
        if program:
            act.detail["content"] = "a program"
        self.written[path] = act
        self.starter(act, path)

    def starter(self, act: Act, path: str) -> None:
        for pattern, claim, attack in STARTER:
            if pattern.search(path):
                level = "high" if "every program" in claim else "medium"
                self.claim(act, claim, level, "medium", attack)

    def on_chmod_common(self, event: "_Event") -> None:
        mode = number(event.arguments.get("mode"))
        path = event.text("pathname")
        if path and (mode is None or mode & 0o111):
            self.note(event, "file", "make-executable", path)

    def on_security_inode_unlink(self, event: "_Event") -> None:
        path = event.text("pathname")
        act = self.note(event, "file", "delete", path)
        if path in self.sample:
            self.claim(act, "Deletes its own file", "medium", "medium", "T1070.004")

    def on_security_inode_rename(self, event: "_Event") -> None:
        old, new = event.text("old_path"), event.text("new_path")
        act = self.note(event, "file", "move", new, **{"from": old[:1000]})
        if old in self.written:
            self.written[new] = act
        self.starter(act, new)

    def on_symlink(self, event: "_Event") -> None:
        self.starter(
            self.note(event, "file", "link", event.text("linkpath"), to=event.text("target", 1000)),
            event.text("linkpath"),
        )

    on_symlinkat = on_symlink

    # Network

    def on_security_socket_connect(self, event: "_Event") -> None:
        address, port = event.address("remote_addr")
        if not address or (is_loopback(address) and port == "53"):
            return  # the guest's own resolver; the names it is asked for are events themselves
        self.note(event, "network", "connect", with_port(address, port))
        if is_public(address):
            self.indicator("ip", address, "contacted in the sandbox")

    def on_security_socket_listen(self, event: "_Event") -> None:
        address, port = event.address("local_addr")
        if address and port != "0" and not is_loopback(address):
            act = self.note(event, "network", "listen", with_port(address, port))
            self.claim(act, "Waits for connections from outside", "low", "medium")

    def on_net_packet_dns_request(self, event: "_Event") -> None:
        asked = event.arguments.get("dns_questions")
        for item in asked[:20] if isinstance(asked, list) else []:
            name = as_text(table(item).get("query"), 300)
            if name:
                self.note(event, "network", "look-up", name)
                if NAMES.fullmatch(name) and not NOT_NAMES.search(name):
                    self.indicator("domain", name.lower().rstrip("."), "looked up in the sandbox")

    def on_net_packet_http_request(self, event: "_Event") -> None:
        asked = table(event.arguments.get("http_request"))
        host, path = as_text(asked.get("host"), 300), as_text(asked.get("uri_path"))
        if host:
            address = f"http://{host}{path}"
            self.note(event, "network", "request", address, method=as_text(asked.get("method"), 20))
            self.indicator("url", address, "requested in the sandbox")

    # The operating system

    def on_do_init_module(self, event: "_Event") -> None:
        act = self.note(event, "system", "load-kernel-module", event.text("name"))
        if not event.failed:
            said = "Loads code into the operating system's core"
            self.claim(act, said, "high", "medium", "T1547.006")

    def on_security_bpf_prog(self, event: "_Event") -> None:
        act = self.note(event, "system", "load-kernel-filter", event.text("name"))
        said = "Loads a small program into the operating system's core (eBPF)"
        self.claim(act, said, "medium", "medium", "T1014")

    # The end

    def indicator(self, kind: str, value: str, context: str) -> None:
        if (kind, value) in self.indicators:
            return
        if len(self.indicators) >= MAX_INDICATORS:
            self.result.incomplete(f"only {MAX_INDICATORS} addresses were kept")
            return
        self.indicators.add((kind, value))
        self.result.indicator(kind, value, context)

    def finish(self) -> None:
        given = self.about.get("arguments")
        sha256 = as_text(self.about.get("sha256"))
        known = bool(SHA256.fullmatch(sha256))
        self.result.facts = {
            "sandbox": "Tracee",
            "report_on": sha256 if known else "",
            "started": as_text(self.about.get("started"), 40),
            "seconds": as_text(self.about.get("seconds"), 20),
            "machine": as_text(self.about.get("machine"), 100),
            "sample": {
                "name": as_text(self.about.get("name"), 300),
                "arguments": [as_text(word, 300) for word in given[:50]]
                if isinstance(given, list)
                else [],
            },
        }
        if not known:
            self.result.incomplete("the recording does not say which file it is about")
        if self.about.get("ended") == "too much":
            self.result.incomplete("the recording was stopped early because it became too large")
        if self.about.get("ended") == "tracee stopped":
            self.result.incomplete("Tracee stopped early, perhaps because the sample stopped it")
        if self.damaged:
            self.result.incomplete(f"{self.damaged} lines of the recording could not be read")
        self.keep()
        for claim, (severity, confidence, attack, acts) in self.found.items():
            places = [deadduck_plugin.event(a.number) for a in acts if a.number >= 0][:MAX_PLACES]
            evidence = places or [offset(0, 1)]
            self.result.finding(claim, severity, confidence, evidence, (attack,) if attack else ())
        if not self.starts:
            self.result.incomplete("the recording does not show that anything ran")
        elif self.starts == len(self.acts) == 1:
            self.result.incomplete(
                "the sample did next to nothing, so what it does elsewhere is not known"
            )

    def keep(self) -> None:
        """Number the events by time. Finding events come first if there are too many."""
        cited = {id(act) for _, _, _, acts in self.found.values() for act in acts[:MAX_PLACES]}
        kept = self.acts
        if len(kept) + self.dropped > MAX_EVENTS:
            total = len(kept) + self.dropped
            self.result.incomplete(f"only {MAX_EVENTS} of {total} events were kept")
            kept = sorted(kept, key=lambda act: (id(act) not in cited, FIRST.index(act.kind)))
        first = self.first or 0
        for act in sorted(kept[:MAX_EVENTS], key=lambda act: act.time):
            act.number = self.result.event(
                act.kind,
                act.action,
                act.target,
                time=(act.time - first) // 1_000_000,
                process=act.process,
                parent=act.parent,
                detail=act.detail,
            )


@dataclass
class _Event:
    time: int
    process: int
    name: str
    failed: bool
    arguments: dict[str, Any]

    def text(self, name: str, longest: int = 4000) -> str:
        return as_text(self.arguments.get(name), longest)

    def is_socket(self, name: str) -> bool:
        value = self.arguments.get(name)
        plain = number(value)
        return "S_IFSOCK" in as_text(value) or (plain or 0) & 0o170000 == SOCKET

    def address(self, name: str) -> tuple[str, str]:
        """An internet address with its port, or two empty texts."""
        given = table(self.arguments.get(name))
        for start in ("sin", "sin6"):
            if address := as_text(given.get(f"{start}_addr"), 60):
                return address, as_text(given.get(f"{start}_port"), 10)
        return "", ""


def with_port(address: str, port: str) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def is_public(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_loopback(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def main() -> None:
    recording = Recording()
    if SAMPLE.stat().st_size > LARGEST:
        recording.result.incomplete(f"the recording is larger than {LARGEST // MB} MB")
    else:
        with SAMPLE.open("rb") as file:
            recording.read(iter(lambda: file.readline(LONGEST_LINE + 1), b""))
    recording.result.save()


if __name__ == "__main__":
    main()

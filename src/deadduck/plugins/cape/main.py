"""Reads the report of a CAPE sandbox: what the sample did, and what CAPE made of it.

The report is as hostile as the sample, which chose most of the texts in it.
"""

import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import deadduck_plugin
from deadduck_plugin import SAMPLE, Result, offset
from deadduck_text import indicators

from deadduck.plugins.cape.calls import Call, as_text, lighter, with_port

MB = 1024 * 1024
LARGEST = 256 * MB
MAX_EVENTS = 9_000
MAX_SIGNATURES = 1_000
MAX_PLACES = 5  # events to show for each signature
MAX_TRAFFIC = 900
MAX_LISTED = 200
MAX_INDICATORS = 2_000
MAX_FAMILIES = 20
LARGEST_LIST = 8 * MB  # how far to look for a signature in the list of them
# How the names of CAPE's signatures begin when a sample looks for a sandbox or avoids one.
EVASIVE = ("antivm_", "antisandbox_", "antidebug_", "antiemu_", "antianalysis_", "stealth_timeout")
FIRST = ("process", "network", "system", "registry", "file")  # what to keep if there is too much
# CAPE's signatures also fire on ordinary installers, so not even three serious ones are proof.
WEIGHTS = {0: ("info", "medium"), 1: ("low", "low"), 2: ("medium", "low")}
SERIOUS = ("high", "low")
SHA256 = re.compile(r"[0-9a-f]{64}")
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
NAMES = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\.?", re.I)
NOT_NAMES = re.compile(r"\.(?:arpa|local|lan|home|internal)\.?$|^(?:wpad|localhost)\b", re.I)


def table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def rows(value: Any) -> Iterator[dict[str, Any]]:
    """The objects of a list, whatever else is in it."""
    return (
        (item for item in value if isinstance(item, dict)) if isinstance(value, list) else iter(())
    )


def is_public(value: str) -> bool:
    """Whether this address is on the internet, and not a part of the sandbox."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def moment(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S,%f")
    except ValueError:
        return None


@dataclass
class Found:
    """An event before it has a number."""

    time: int | None
    event: dict[str, Any]
    places: list[tuple[str, int]] = field(default_factory=list)  # CAPE's process and call numbers
    number: int = -1


class Report:
    def __init__(self, data: bytes, report: dict[str, Any]) -> None:
        self.data = data
        self.report = report
        self.result = Result()
        self.start: datetime | None = None
        self.numbers: dict[str, int] = {}  # the last process that had each system number
        self.cited: dict[tuple[str, int], int] = {}  # events by CAPE's process and call number
        self.acts: list[Found] = []
        self.traffic: set[tuple[str, str]] = set()
        self.indicators: set[tuple[str, str]] = set()
        # Where the signatures are, to show the reader the right place.
        self.listed_at = max(data.rfind(b'"signatures"'), 0)

    def read(self) -> None:
        self.about()
        self.behaviour()
        self.families()
        self.signatures()
        self.network()
        self.evasion()

    # What the report is about

    def about(self) -> None:
        info, target = table(self.report.get("info")), table(self.report.get("target"))
        file = table(target.get("file"))
        sha256 = as_text(file.get("sha256")).lower()
        name = file.get("name")
        machine = table(info.get("machine"))
        score = self.report.get("malscore")
        self.result.facts = {
            "sandbox": "CAPE",
            "version": as_text(info.get("version"), 100),
            "started": as_text(info.get("started"), 40),
            "seconds": as_text(info.get("duration"), 20),
            "machine": as_text(machine.get("label") or machine.get("name"), 100),
            "package": as_text(info.get("package"), 100),
            "network": as_text(info.get("route"), 100),
            "score": score if type(score) in (int, float) else None,
            "sample": {
                "name": as_text(name[0] if isinstance(name, list) and name else name, 300),
                "url": as_text(target.get("url"), 1000),
            },
            "dropped": self.files("dropped", self.report.get("dropped")),
            "payloads": self.files("payloads", table(self.report.get("CAPE")).get("payloads")),
        }
        known = bool(SHA256.fullmatch(sha256))
        self.result.facts["report_on"] = sha256 if known else ""
        if not known:
            self.result.incomplete("the report does not say which file it is about")

    def files(self, what: str, value: Any) -> list[dict[str, str]]:
        """Files that CAPE collected. The report holds their hashes, but not the files."""
        found = []
        for item in rows(value):
            paths = item.get("guest_paths")
            name = paths[0] if isinstance(paths, list) and paths else item.get("name")
            if isinstance(name, list):
                name = name[0] if name else ""
            row = {
                "name": as_text(name, 300),
                "sha256": as_text(item.get("sha256"), 64),
                "type": as_text(item.get("cape_type") or item.get("type"), 200),
            }
            if SHA256.fullmatch(row["sha256"]):
                found.append(row)
                if len(found) <= MAX_LISTED:
                    self.indicator("sha256", row["sha256"], f"{what} in the sandbox")
        if len(found) > MAX_LISTED:
            self.result.incomplete(f"only the first {MAX_LISTED} of {len(found)} {what} are listed")
        return found[:MAX_LISTED]

    # What the sample did

    def behaviour(self) -> None:
        behaviour = table(self.report.get("behavior"))
        processes = [
            (moment(as_text(item.get("first_seen"), 40)), item)
            for item in rows(behaviour.get("processes"))
        ]
        if not processes:
            self.result.incomplete("the report holds no record of what the processes did")
        self.start = min((when for when, _ in processes if when), default=None)
        # Sorted by time, so a parent always comes before its children, and none can form a circle.
        processes.sort(key=lambda pair: pair[0] or datetime.min)
        found: list[Found] = []
        for number, (when, item) in enumerate(processes, 1):
            pid = as_text(item.get("process_id"), 20)
            command = as_text(table(item.get("environ")).get("CommandLine"))
            image = as_text(item.get("module_path"), 1000)
            name = as_text(item.get("process_name"), 300)
            event = {
                "kind": "process",
                "action": "start",
                "target": command or image or name or "unknown",
                "process": number,
                "parent": self.numbers.get(as_text(item.get("parent_id"), 20)),
                "detail": {k: v for k, v in (("name", name), ("image", image), ("pid", pid)) if v},
            }
            found.append(Found(self.since(when), event))
            self.numbers[pid] = number
        for number, (_, item) in enumerate(processes, 1):
            found += self.calls(item.get("calls"), number, as_text(item.get("process_id"), 20))
        self.keep(found)

    def calls(self, value: Any, process: int, pid: str) -> list[Found]:
        """What one process did. The same thing done again is counted, and not listed twice."""
        seen: dict[tuple[str, str, str], Found] = {}
        for call in value if isinstance(value, list) else []:
            if not isinstance(call, Call):
                continue
            other = call.target if call.action == "inject" else call.detail.get("pid")
            if (call.action == "inject" and other in (pid, "0")) or (
                call.action == "launch" and other in self.numbers
            ):
                continue  # its own thread, or a process that is listed itself
            if call.action == "inject" and call.target in self.numbers:
                call.detail["into"] = str(self.numbers[call.target])
            key = (call.kind, call.action, call.target)
            if key in seen:
                detail = seen[key].event["detail"]
                detail["times"] = str(int(detail.get("times", "1")) + 1)
            else:
                event = {
                    "kind": call.kind,
                    "action": call.action,
                    "target": f"process {call.target}" if call.action == "inject" else call.target,
                    "process": process,
                    "detail": call.detail,
                }
                seen[key] = Found(self.since(moment(call.when)), event)
            if call.number is not None:
                seen[key].places.append((pid, call.number))
        return list(seen.values())

    def since(self, when: datetime | None) -> int | None:
        if when is None or self.start is None or when < self.start:
            return None
        return int((when - self.start).total_seconds() * 1000)

    def keep(self, found: list[Found]) -> None:
        if len(found) > MAX_EVENTS:
            self.result.incomplete(f"only {MAX_EVENTS} of {len(found)} events were kept")
            found = sorted(found, key=lambda item: FIRST.index(item.event["kind"]))[:MAX_EVENTS]
        found.sort(key=lambda item: (item.time is None, item.time or 0))
        self.acts = found
        for item in found:
            number = self.result.event(**item.event, time=item.time)
            item.number = number
            self.cited.update(dict.fromkeys(item.places, number))

    # What CAPE made of it

    def place(self, name: str, start: int = 0) -> dict[str, Any]:
        """Where the report has this name, or where it should be if it is written otherwise."""
        quoted = json.dumps(name).encode()
        found = self.data.find(quoted, start, start + LARGEST_LIST if start else None)
        return offset(start, 1) if found < 0 else offset(found, len(quoted))

    def signatures(self) -> None:
        attack: dict[str, list[str]] = {}
        for item in rows(self.report.get("ttps")):
            given = item.get("ttps", item.get("ttp"))
            for technique in given if isinstance(given, list) else [given]:
                if isinstance(technique, str) and TECHNIQUE.fullmatch(technique):
                    attack.setdefault(as_text(item.get("signature")), []).append(technique)
        found = list(rows(self.report.get("signatures")))
        if len(found) > MAX_SIGNATURES:
            self.result.incomplete(f"only {MAX_SIGNATURES} of {len(found)} signatures were read")
        for item in found[:MAX_SIGNATURES]:
            name = as_text(item.get("name"), 150)
            if not name:
                continue
            level = item.get("severity")
            severity, confidence = SERIOUS
            if type(level) is int:
                severity, confidence = WEIGHTS.get(max(level, 0), SERIOUS)
            events = self.events_of(item)
            evidence = [deadduck_plugin.event(number) for number in events[:MAX_PLACES]]
            self.result.finding(
                f"CAPE: {as_text(item.get('description'), 300) or name}",
                severity,
                confidence,
                [*evidence, self.place(name, self.listed_at)],
                tuple(dict.fromkeys(attack.get(name, [])))[:20],
                rule=f"cape/{name}",
            )

    def events_of(self, signature: dict[str, Any]) -> list[int]:
        found: dict[int, None] = {}
        for key in ("data", "new_data"):
            for item in rows(signature.get(key)):
                call = item.get("cid")
                place = (as_text(item.get("pid"), 20), call)
                if type(call) is int and place in self.cited:
                    found[self.cited[place]] = None
        return list(found)

    def families(self) -> None:
        named: set[str] = set()
        read: dict[str, str] = {}
        configs = [
            (as_text(family, 100), values)
            for config in rows(table(self.report.get("CAPE")).get("configs"))
            for family, values in config.items()
            if not family.startswith("_") and isinstance(values, dict | list)
        ]
        for family, values in configs[:MAX_FAMILIES]:
            text = json.dumps(values, ensure_ascii=False, default=str)[:MB]
            for kind, value in indicators(text):
                self.indicator(kind, value, f"configuration of {family}")
            read[family] = text[:10_000]
            if family and family.lower() not in named:
                named.add(family.lower())
                claim = f"CAPE read the configuration of the malware {family} out of the sample"
                self.result.finding(claim, "high", "high", [self.place(family)])
        if read:
            self.result.facts["configurations"] = read
        for item in list(rows(self.report.get("detections")))[:MAX_FAMILIES]:
            family = as_text(item.get("family"), 100)
            if family and family.lower() not in named:
                named.add(family.lower())
                self.result.finding(
                    f"CAPE recognised the malware {family}",
                    "high",
                    "medium",
                    [self.place(family)],
                )

    # Whether the sample kept something back

    def evasion(self) -> None:
        """A sample that notices the sandbox shows nothing, and that must not look like a pass."""
        found = [
            (name, item)
            for item in list(rows(self.report.get("signatures")))[:MAX_SIGNATURES]
            if (name := as_text(item.get("name"), 150)).startswith(EVASIVE)
        ]
        if found:
            self.result.facts["evasion"] = [
                as_text(item.get("description"), 300) or name for name, item in found[:MAX_LISTED]
            ]
        self.sleeps()
        starts = [item for item in self.acts if item.event["action"] == "start"]
        busy = [item for item in self.acts if item.event["action"] not in ("start", "sleep")]
        if not starts or busy or len(starts) > 1 or self.traffic:
            return
        self.result.incomplete(
            "the sample did next to nothing in the sandbox, so what it does elsewhere is not known"
        )
        if found:
            self.result.finding(
                "Looks for a sandbox, and then does next to nothing in this one",
                "medium",
                "medium",
                [deadduck_plugin.event(starts[0].number), self.place(found[0][0], self.listed_at)],
                ("T1497",),
            )

    def sleeps(self) -> None:
        """Waiting until the sandbox gives up is the simplest way to hide."""
        watched = as_text(table(self.report.get("info")).get("duration"), 20)
        found = [item for item in self.acts if item.event["action"] == "sleep"]
        waits: dict[int, int] = {}
        for item in found:
            if item.event["detail"].get("sandbox", "").lower() != "skipped":
                seconds = int(item.event["target"].partition(" ")[0])
                times = int(item.event["detail"].get("times", "1"))
                process = item.event["process"]
                waits[process] = waits.get(process, 0) + seconds * times
        longest = max(waits.values(), default=0)
        if watched.isdecimal() and longest >= max(int(watched), 1):
            self.result.incomplete(
                f"a process asked to sleep for {longest} seconds, longer than the sandbox watched"
            )
        if found:
            self.result.finding(
                "Sleeps for a long time, which can outlast a sandbox",
                "low",
                "low",
                [deadduck_plugin.event(item.number) for item in found[:MAX_PLACES]],
                ("T1497.003",),
            )

    # What the network saw

    def network(self) -> None:
        network = table(self.report.get("network"))
        for item in rows(network.get("dns")):
            name = as_text(item.get("request"), 300)
            answers = [as_text(answer.get("data"), 300) for answer in rows(item.get("answers"))]
            self.seen("look-up", name, "answers", ", ".join(filter(None, answers))[:1000])
            self.name(name, "looked up in the sandbox")
        for key in ("http", "http_ex", "https_ex"):
            for item in rows(network.get(key)):
                address = as_text(item.get("uri"))
                if address and "://" not in address:  # the newer lists give the parts apart
                    protocol = "https" if key == "https_ex" else "http"
                    address = f"{protocol}://{as_text(item.get('host'), 300)}{address}"
                self.seen("request", address, "method", as_text(item.get("method"), 20))
                if address:
                    self.indicator("url", address, "requested in the sandbox")
        for protocol in ("tcp", "udp"):
            for item in rows(network.get(protocol)):
                address, port = as_text(item.get("dst"), 60), as_text(item.get("dport"), 10)
                if address and port:
                    self.seen("connect", with_port(address, port), "protocol", protocol)
                    if is_public(address):
                        self.indicator("ip", address, "contacted in the sandbox")

    def seen(self, action: str, target: str, about: str, value: str) -> None:
        """Note traffic. CAPE does not say here when it was, or which process caused it."""
        key = (action, target)
        if not target or key in self.traffic:
            return
        if len(self.traffic) >= MAX_TRAFFIC:
            self.result.incomplete(f"only {MAX_TRAFFIC} network events were kept")
            return
        self.traffic.add(key)
        detail = {"seen": "on the network", **({about: value} if value else {})}
        self.result.event("network", action, target, detail=detail)

    def name(self, name: str, context: str) -> None:
        if NAMES.fullmatch(name) and not NOT_NAMES.search(name):
            self.indicator("domain", name.lower().rstrip("."), context)

    def indicator(self, kind: str, value: str, context: str) -> None:
        if (kind, value) in self.indicators:
            return
        if len(self.indicators) >= MAX_INDICATORS:
            self.result.incomplete(f"only {MAX_INDICATORS} addresses and hashes were kept")
            return
        self.indicators.add((kind, value))
        self.result.indicator(kind, value, context)


def main() -> None:
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result = Result()
        result.incomplete(f"the report is larger than {LARGEST // MB} MB")
        result.save()
        return
    data = SAMPLE.read_bytes()
    try:
        report = json.loads(data, object_hook=lighter)
    except (ValueError, RecursionError):
        report = None
    if isinstance(report, dict):
        read = Report(data, report)
        read.read()
        read.result.save()
        return
    result = Result()
    result.incomplete("the report is damaged")
    result.save()


if __name__ == "__main__":
    main()

"""Says who talked to whom in a network capture, and takes out the files that were sent."""

import ipaddress
import itertools
import re
import statistics
from collections import Counter, defaultdict
from typing import Any

import deadduck_plugin
from deadduck_plugin import SAMPLE, Result, offset, request

from deadduck.plugins.network_capture.packets import TCP, UDP, Capture, Flow, Side, Stream
from deadduck.plugins.network_capture.talk import (
    BLANK,
    Lookup,
    Message,
    answers,
    dns,
    mails,
    requests,
    tls,
)

MB = 1024 * 1024
LARGEST = 512 * MB
MAX_EVENTS = 9_900
MAX_FILES = 200
MAX_INDICATORS = 3_000
MAX_LISTED = 300
# A program that asks for orders does so again and again, at nearly the same distance.
CALLS_HOME = 8
SHORTEST_WAIT = 3  # seconds
STEADY = 0.12  # how much the distance may vary, as a part of it
HIDDEN_IN_NAMES = 40  # different long names below one domain
LONG_NAME = 30
MISSING_NAMES = 25  # different names that do not exist
PROGRAMS = {b"MZ": "Windows program", b"\x7fELF": "Linux program"}
HARMLESS_LOOKS = re.compile(r"^(?:image|text|audio|video|font)/", re.I)
SCRIPTED = re.compile(r"powershell|^curl/|^wget/|python-|^certutil|bitsadmin|winhttprequest", re.I)
SHELL = re.compile(
    rb"Microsoft Windows \[[^\]\r\n]{3,40}\][^\0]{0,200}?[A-Z]:\\[^\r\n<>|]{0,200}>"
    rb"|\bPS [A-Z]:\\[^\r\n<>|]{0,200}> |uid=\d+\([\w-]+\) gid=\d+\("
)
WEB_PORTS = {80, 8080, 8000, 8008, 8888, 3128}
LOCAL_NAMES = re.compile(
    r"\.(?:arpa|local|lan|home|internal|localdomain)$|^(?:wpad|isatap)\b|^[^.]+$", re.I
)
DAMAGE = re.compile(r"[^\w.-]")


def is_public(address: str) -> bool:
    return ipaddress.ip_address(address).is_global


def with_port(end: tuple[str, int]) -> str:
    address, port = end
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def parent(name: str) -> str:
    """The domain that somebody registered, near enough: ``a.b.example.co.uk`` is an exception."""
    return ".".join(name.lower().split(".")[-2:])


class Check:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.result = Result()
        self.capture = Capture(data)
        self.room = request()["limits"]["output_mb"] * MB * 0.9
        self.files = 0
        self.indicators: set[tuple[str, str]] = set()
        self.names: dict[str, str] = {}  # which name an address was looked up under
        self.encrypted = 0
        self.lookups: dict[tuple[str, str], list[tuple[Lookup, Flow, int]]] = {}
        self.events = 0

    def read(self) -> None:
        capture = self.capture
        for problem in capture.problems:
            self.result.incomplete(problem)
        for flow in capture.flows:
            if flow.protocol == UDP and 53 in (flow.server[1], flow.client[1]):
                self.dns(flow)
        self.looked_up()
        for flow in capture.flows:
            if flow.protocol == TCP:
                self.connection(flow)
            elif flow.server[1] == 443:
                self.encrypted += 1
        self.calling_home()
        if self.encrypted:
            word = "connection" if self.encrypted == 1 else "connections"
            self.result.incomplete(
                f"the content of {self.encrypted} encrypted {word} cannot be read"
            )
        busiest = Counter[tuple[str, str]]()
        for flow in capture.flows:
            protocol = "tcp" if flow.protocol == TCP else "udp"
            busiest[(with_port(flow.server), protocol)] += flow.sent.size + flow.received.size
        self.result.facts = {
            "packets": capture.count,
            "seconds": round(capture.ended - (capture.began or capture.ended), 1),
            "connections": len(capture.flows),
            "computers": sorted({flow.client[0] for flow in capture.flows})[:MAX_LISTED],
            "servers": [
                {
                    "address": address,
                    "protocol": protocol,
                    "name": self.names.get(address.rpartition(":")[0].strip("[]"), ""),
                    "bytes": size,
                }
                for (address, protocol), size in busiest.most_common(MAX_LISTED)
            ],
        }

    # Bookkeeping

    def event(self, flow: Flow, action: str, target: str, **detail: str) -> int | None:
        """The number of the event, or None if there are too many."""
        if self.events >= MAX_EVENTS:
            self.result.incomplete(f"only the first {MAX_EVENTS} events were kept")
            return None
        self.events += 1
        began = self.capture.began
        time = None if began is None or not flow.time else max(0, round((flow.time - began) * 1000))
        shown = {name: value[:1000] for name, value in detail.items() if value}
        return self.result.event("network", action, target, time=time, detail=shown)

    def indicator(self, kind: str, value: str, context: str) -> None:
        if (kind, value) in self.indicators:
            return
        if len(self.indicators) >= MAX_INDICATORS:
            self.result.incomplete(f"only {MAX_INDICATORS} addresses were kept")
            return
        self.indicators.add((kind, value))
        self.result.indicator(kind, value[:4000], context)

    def add(
        self, claim: str, level: str, event: int | None, place: tuple[int, int], *attack: str
    ) -> None:
        severity, confidence = level.split("/")
        evidence = [offset(*place)]
        if event is not None:
            evidence.insert(0, deadduck_plugin.event(event))
        self.result.finding(claim, severity, confidence, evidence, attack)

    def save(self, name: str, content: bytes, how: str) -> None:
        if self.files >= MAX_FILES or len(content) > self.room:
            self.result.incomplete("not every file that was sent was taken out")
            return
        self.files += 1
        self.room -= len(content)
        self.result.new_file(name, how).write_bytes(content)

    # DNS

    def dns(self, flow: Flow) -> None:
        for side in (flow.sent, flow.received):
            for piece in side.pieces:
                if found := dns(self.data[piece.start : piece.end]):
                    self.lookups.setdefault((found.name.lower(), found.kind), []).append(
                        (found, flow, piece.start)
                    )

    def looked_up(self) -> None:
        below: dict[str, dict[str, tuple[Flow, int]]] = defaultdict(dict)
        missing: dict[str, tuple[int | None, int]] = {}
        for (name, kind), seen in self.lookups.items():
            _, flow, start = seen[0]
            told = dict.fromkeys(value for found, _, _ in seen for value in found.answers)
            failed = any(found.failed for found, _, _ in seen)
            count = sum(not found.is_answer for found, _, _ in seen)
            number = self.event(
                flow,
                "look-up",
                name,
                type=kind,
                answers="does not exist" if failed else ", ".join(told),
                times=str(count) if count > 1 else "",
            )
            for value in told:
                self.names.setdefault(value, name)
            if LOCAL_NAMES.search(name):
                continue
            if not DAMAGE.search(name):
                self.indicator("domain", name, "looked up in the capture")
            if failed:
                missing[name] = (number, start)
            if len(name) - len(parent(name)) > LONG_NAME:
                below[parent(name)][name] = (flow, start)
        for domain, names in below.items():
            if len(names) >= HIDDEN_IN_NAMES:
                _, start = next(iter(names.values()))
                self.add(
                    f"Looks up {len(names)} long names below {domain[:100]}, which can carry data"
                    " out in the names themselves",
                    "medium/medium",
                    None,
                    (start, 12),
                    "T1071.004",
                )
        if len({parent(name) for name in missing}) >= MISSING_NAMES:
            number, start = next(iter(missing.values()))
            self.add(
                f"Looks up {len(missing)} names that do not exist, as malware does that makes up"
                " its server's name anew each day",
                "medium/medium",
                number,
                (start, 12),
                "T1568.002",
            )

    # Connections

    def connection(self, flow: Flow) -> None:
        sent, received = Stream(self.data, flow.sent), Stream(self.data, flow.received)
        if not flow.sure and not flow.sent.pieces and not flow.received.pieces:
            return
        hello = tls(sent.data)
        self.event(
            flow,
            "connect",
            with_port(flow.server),
            name=(hello.server if hello else "") or self.names.get(flow.server[0], ""),
            sent=f"{flow.sent.size} bytes" if flow.sent.size else "",
            received=f"{flow.received.size} bytes" if flow.received.size else "",
            result="" if flow.answered else "no answer",
            ja4=hello.ja4 if hello else "",
        )
        if is_public(flow.server[0]):
            self.indicator("ip", flow.server[0], "contacted in the capture")
        if hello:
            self.encrypted += 1
            if hello.server and not DAMAGE.search(hello.server) and "." in hello.server:
                self.indicator("domain", hello.server.lower(), "contacted in the capture")
            return
        asked = list(requests(sent.data))
        if asked:
            self.http(flow, sent, received, asked)
            return
        self.cut(flow.sent, sent)
        self.cut(flow.received, received)
        for start, mail in mails(sent.data):
            number = self.event(flow, "send-mail", with_port(flow.server))
            self.add(
                "Hands a message to a mail server without encryption",
                "low/medium",
                number,
                sent.place(start, 100),
                "T1071.003",
            )
            self.save("message.eml", mail, "extracted")
        for stream in (sent, received):
            self.raw(flow, stream)

    def cut(self, side: Side, stream: Stream) -> None:
        if side.pieces and not stream.complete:
            self.result.incomplete("some connections have parts missing")

    def raw(self, flow: Flow, stream: Stream) -> None:
        """What nothing else could read: a shell, or a program sent as it is."""
        place = with_port(flow.server)
        if match := SHELL.search(stream.data[: 4 * MB]):
            self.add(
                f"Somebody works in a command line over an unencrypted connection with {place}",
                "high/medium",
                None,
                stream.place(match.start(), len(match[0])),
                "T1059",
            )
        kind = next((k for magic, k in PROGRAMS.items() if stream.data.startswith(magic)), "")
        # Some send the size first.
        if not kind and re.match(rb".{2,8}MZ.{58}[\s\S]{4}", stream.data[:80], re.S):
            begin = stream.data.index(b"MZ")
            if b"This program cannot be run" in stream.data[begin : begin + 512]:
                kind = PROGRAMS[b"MZ"]
                self.save("program.bin", stream.data[begin:], "downloaded")
        elif kind:
            self.save("program.bin", stream.data, "downloaded")
        if kind:
            self.add(
                f"A {kind} was sent over a bare connection with {place}",
                "high/medium",
                None,
                stream.place(0, 64),
                "T1095",
                "T1105",
            )

    # HTTP

    def http(self, flow: Flow, sent: Stream, received: Stream, asked: list[Message]) -> None:
        self.cut(flow.sent, sent)
        self.cut(flow.received, received)
        told = list(answers(received.data, asked))
        for number, question in enumerate(asked):
            answer = told[number] if number < len(told) else None
            self.exchange(flow, sent, received, question, answer)

    def exchange(
        self, flow: Flow, sent: Stream, received: Stream, question: Message, answer: Message | None
    ) -> None:
        method, path = question.first
        host = question.headers.get("host", "") or with_port(flow.server).removesuffix(":80")
        address = path if "://" in path[:10] else f"http://{host}{path}"
        agent = question.headers.get("user-agent", "")
        number = self.event(
            flow,
            "request",
            address,
            method=method,
            agent=agent,
            status=answer.first[0] if answer else "no answer",
            sent=f"{len(question.body)} bytes" if question.body else "",
            received=f"{len(answer.body)} bytes" if answer else "",
        )
        blank = BLANK.search(sent.data, question.start)
        size = (blank.start() if blank else len(sent.data)) - question.start
        place = sent.place(question.start, min(size, 2000))
        if method != "CONNECT":
            self.indicator("url", address, "requested in the capture")
        if SCRIPTED.search(agent):
            self.add(
                f"A script or command-line tool fetches something: {agent[:150]}",
                "medium/low",
                number,
                place,
                "T1071.001",
            )
        if flow.server[1] not in WEB_PORTS and is_public(flow.server[0]):
            self.add(
                f"Speaks HTTP on the unusual port {flow.server[1]}",
                "low/medium",
                number,
                place,
                "T1571",
            )
        if question.body and len(question.body) >= 16:
            self.save("sent.bin", question.body, "extracted")
        if answer is None:
            return
        if not answer.whole:
            self.result.incomplete("some downloads are not complete in the capture")
        if answer.body:
            self.download(number, received, answer, address)

    def download(self, number: int | None, received: Stream, answer: Message, address: str) -> None:
        name = re.split(r"[?#]", address)[0].rpartition("/")[2] or "index.html"
        self.save(name[:200], answer.body, "downloaded")
        kind = next((k for magic, k in PROGRAMS.items() if answer.body.startswith(magic)), "")
        if not kind:
            return
        place = received.place(answer.start, 200)
        said = answer.headers.get("content-type", "")
        self.add(f"Downloads a {kind} without encryption", "medium/low", number, place, "T1105")
        looks = re.search(r"\.(?:jpe?g|png|gif|bmp|txt|css|js|html?|dat|ico|svg)$", name, re.I)
        if HARMLESS_LOOKS.search(said) or looks:
            self.add(
                f"Downloads a {kind} that passes for something else ({(said or name)[:100]})",
                "high/medium",
                number,
                place,
                "T1105",
                "T1036.008",
            )

    # Patterns

    def calling_home(self) -> None:
        """Connections to one place at a steady distance, which people do not make."""
        times: dict[tuple[str, int, str], list[Flow]] = defaultdict(list)
        for flow in self.capture.flows:
            if flow.protocol == TCP and flow.time and is_public(flow.server[0]):
                times[(*flow.server, flow.client[0])].append(flow)
        for (address, port, _), flows in times.items():
            if len(flows) <= CALLS_HOME:
                continue
            began = sorted(flow.time for flow in flows)
            waits = [later - earlier for earlier, later in itertools.pairwise(began)]
            middle = statistics.median(waits)
            if middle < SHORTEST_WAIT:
                continue
            spread = statistics.median(abs(wait - middle) for wait in waits)
            if spread > middle * STEADY:
                continue
            shown = self.names.get(address, address)
            self.add(
                f"Connects to {shown[:200]} port {port} {len(flows)} times, about every"
                f" {middle:.0f} seconds, as malware does that waits for orders",
                "medium/medium",
                None,
                (flows[0].start, min(40, len(self.data) - flows[0].start)),
                "T1071",
            )


def main() -> None:
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result: Any = Result()
        result.incomplete(f"the capture is larger than {LARGEST // MB} MB")
        result.save()
        return
    check = Check(SAMPLE.read_bytes())
    check.read()
    check.result.save()


if __name__ == "__main__":
    main()

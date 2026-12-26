import gzip
import random
from pathlib import Path

import pytest

from deadduck.core.results import CheckedResult, check_result
from deadduck.plugins.network_capture import main as network
from deadduck.plugins.network_capture.packets import Capture, Stream
from deadduck.plugins.network_capture.talk import dns, requests, tls
from tests import captures
from tests.captures import HOME, SERVER, http, lookup, pcap, pcapng, talk

from .test_results import MANIFEST, SHA

PROGRAM = b"MZ" + bytes(3000)


class Reader:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.files: dict[str, bytes] = {}

    def __call__(self, data: bytes) -> CheckedResult:
        """What DeadDuck accepts of the result."""
        check = network.Check(data)
        check.read()
        check.result.save()
        checked = check_result((self.folder / "result.json").read_bytes(), MANIFEST, SHA, len(data))
        assert checked.dropped == ()
        self.files = {
            note.name: (self.folder / "files" / path).read_bytes()
            for path, note in checked.children.items()
        }
        return checked


@pytest.fixture
def read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Reader:
    monkeypatch.setattr("deadduck_plugin.RESULT", tmp_path / "result.json")
    monkeypatch.setattr("deadduck_plugin.FILES", tmp_path / "files")
    monkeypatch.setattr(network, "request", lambda: {"limits": {"output_mb": 10}})
    return Reader(tmp_path)


def claims(result: CheckedResult) -> list[tuple[str, str, str]]:
    return [(f.claim, f.severity.value, f.confidence.value) for f in result.findings]


@pytest.mark.parametrize("form", [pcap, pcapng, lambda p: pcapng(p, ">")])
def test_a_download_in_each_format(read: Reader, form: object) -> None:
    asked, told = http("/a/pic.jpg?x=1", PROGRAM, "image/jpeg", User_Agent="WindowsPowerShell/5.1")
    packets = [*lookup("bad.example.com", SERVER), *talk(asked, told)]
    data = form(packets)  # type: ignore[operator]
    result = read(data)
    url = "http://bad.example.com/a/pic.jpg?x=1"
    assert [(e.time, e.action, e.target) for e in result.events] == [
        (0, "look-up", "bad.example.com"),
        (20, "connect", f"{SERVER}:80"),
        (20, "request", url),
    ]
    assert result.events[0].detail == {"type": "A", "answers": SERVER}
    assert result.events[1].detail["name"] == "bad.example.com"
    assert result.events[2].detail["received"] == "3002 bytes"
    assert read.files == {"pic.jpg": PROGRAM}
    assert {(i.kind, i.value) for i in result.indicators} == {
        ("domain", "bad.example.com"),
        ("ip", SERVER),
        ("url", url),
    }
    assert [claim[1:] for claim in claims(result)] == [
        ("medium", "low"),
        ("medium", "low"),
        ("high", "medium"),
    ]
    disguise = result.findings[2]
    assert "Windows program that passes for something else (image/jpeg)" in disguise.claim
    event, place = disguise.evidence
    assert result.events[event.start].target == url
    assert data[place.start :].startswith(b"HTTP/1.1 200 OK")
    assert result.incomplete == ""


def test_packets_in_disorder_sent_twice_and_with_other_wrapping(read: Reader) -> None:
    asked, told = http("/a.txt", bytes(range(256)) * 20)
    packets = talk(asked, told, piece=300)
    begin, rest = packets[:2], packets[2:]
    random.Random(1).shuffle(rest)  # noqa: S311
    # One that holds the end of one packet and the start of the next.
    overlap = captures.tcp((SERVER, 80), (HOME, 50_000), 1000 + 450, 0x18, told[450:900])
    read(pcap([*begin, overlap, *rest, *rest[:5]]))
    assert read.files == {"a.txt": bytes(range(256)) * 20}
    tagged = [captures.ethernet(p[14:], b"\x81\x00\x00\x05") for p in packets]
    read(pcap(tagged))
    assert read.files == {"a.txt": bytes(range(256)) * 20}
    read(pcap([p[14:] for p in packets], link=101))
    assert read.files == {"a.txt": bytes(range(256)) * 20}


def test_a_missing_part_is_said(read: Reader) -> None:
    asked, told = http("/a.txt", bytes(5000))
    packets = talk(asked, told)
    del packets[5]
    assert "parts missing" in read(pcap(packets)).incomplete
    assert "middle of a packet" in read(pcap(packets)[:-3]).incomplete


def test_the_end_of_an_earlier_connection_tells_the_sides_apart() -> None:
    [flow] = Capture(pcap(talk(b"a", b"b")[3:])).flows
    assert (flow.server, flow.sure) == ((SERVER, 80), False)


def test_ports_used_again_are_two_connections() -> None:
    capture = Capture(pcap([*talk(b"one"), captures.tcp((HOME, 50_000), (SERVER, 80), 5, 2)]))
    assert len(capture.flows) == 2
    assert Stream(capture.data, capture.flows[0].sent).data == b"one"


def test_ipv6(read: Reader) -> None:
    here, there = ("2001:db8::1", 50_000), ("2606:4700::1", 80)
    asked, _ = http("/", b"")
    result = read(pcap([captures.tcp(here, there, 0, 2), captures.tcp(here, there, 1, 24, asked)]))
    assert result.events[0].target == "[2606:4700::1]:80"
    assert result.events[1].detail["status"] == "no answer"


def test_answers_in_pieces_and_packed(read: Reader) -> None:
    packed = gzip.compress(b"hello " * 100)
    chunks = b"%x\r\n%s\r\n0\r\n\r\n" % (len(packed), packed)
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
    first, _ = http("/one", b"")
    second, plain = http("/two", b"second")
    wait = b"HTTP/1.1 100 Continue\r\n\r\n"
    read(pcap(talk(first + second, wait + head + chunks + plain)))
    assert read.files == {"one": b"hello " * 100, "two": b"second"}


def test_the_fingerprint_of_the_ja4_description(read: Reader) -> None:
    found = tls(captures.hello())
    assert found
    assert (found.server, found.ja4) == (
        "bad.example.com",
        "t13d1516h2_8daaf6152771_e5627efa2ab1",
    )
    result = read(pcap(talk(captures.hello(), server=(SERVER, 443))))
    assert result.events[0].detail["ja4"] == found.ja4
    assert "1 encrypted connection cannot be read" in result.incomplete


def test_a_shell_and_a_bare_program(read: Reader) -> None:
    shell = (
        b"Microsoft Windows [Version 10.0.19045]\r\n(c) Microsoft\r\n\r\nC:\\Users\\a>whoami\r\n"
    )
    result = read(pcap(talk(shell, server=(SERVER, 4444))))
    [found] = claims(result)
    assert found[1:] == ("high", "medium")
    assert "command line" in found[0]
    result = read(pcap(talk(b"x", PROGRAM, server=(SERVER, 4444))))
    assert [claim[1:] for claim in claims(result)] == [("high", "medium")]
    assert read.files == {"program.bin": PROGRAM}


def test_mail_is_taken_out(read: Reader) -> None:
    sent = b"EHLO a\r\nMAIL FROM:<a@example.com>\r\nDATA\r\nSubject: x\r\n\r\n..hi\r\n.\r\nQUIT\r\n"
    result = read(pcap(talk(sent, server=(SERVER, 587))))
    assert read.files == {"message.eml": b"Subject: x\r\n\r\n.hi"}
    assert claims(result)[0][1:] == ("low", "medium")


def test_steady_calls_home_and_people_who_browse(read: Reader) -> None:
    noise = random.Random(1)  # noqa: S311
    asked, told = http("/", b"")
    packets, times = [], []
    for number in range(12):
        more = talk(asked, told, port=50_000 + number)
        packets += more
        times += [number * 60 + noise.random()] * len(more)
    [found] = claims(read(pcap(packets, times=times)))
    assert "12 times, about every 60 seconds" in found[0]
    times = [0.0]
    for packet in packets[1:]:
        begins = packet[14 + 20 + 13] == 2
        times.append(times[-1] + (noise.expovariate(1 / 60) if begins else 0))
    assert claims(read(pcap(packets, times=times))) == []


def test_names_that_carry_data_or_do_not_exist(read: Reader) -> None:
    noise = random.Random(1)  # noqa: S311
    long = [f"{noise.randbytes(20).hex()}.t.example.com" for _ in range(45)]
    [found] = claims(read(pcap([p for name in long for p in lookup(name, SERVER)])))
    assert "45 long names below example.com" in found[0]
    made_up = [f"{noise.randbytes(5).hex()}.com" for _ in range(30)]
    result = read(pcap([p for name in made_up for p in lookup(name, code=3)]))
    assert "30 names that do not exist" in claims(result)[0][0]
    assert result.events[0].detail["answers"] == "does not exist"


def test_ordinary_traffic_gives_no_finding(read: Reader) -> None:
    asked, told = http("/index.html", b"<html>", "text/html", User_Agent="Mozilla/5.0")
    data = pcap([*lookup("www.example.com", SERVER), *talk(asked, told)])
    assert claims(read(data)) == []


def test_names_that_point_at_themselves_end() -> None:
    assert dns(captures.dns("a.b")[:12] + b"\xc0\x0c" + bytes(8)) is None


def test_damage_anywhere_is_survived(read: Reader) -> None:
    noise = random.Random(1)  # noqa: S311
    asked, told = http("/a.exe", PROGRAM)
    packets = [
        *lookup("bad.example.com", SERVER),
        *talk(asked, told),
        *talk(captures.hello(), port=50_001, server=(SERVER, 443)),
    ]
    for form in (pcap, pcapng):
        good = form(packets)
        for _ in range(300):
            data = bytearray(good)
            for _ in range(noise.randrange(1, 12)):
                data[noise.randrange(len(data))] = noise.randrange(256)
            read(bytes(data[: noise.randrange(24, len(data) + 1)]))


def test_requests_without_an_end_do_not_stall() -> None:
    assert len(list(requests(b"GET / HTTP/1.1\r\n\r\n" * 5000))) == 5000
    assert len(list(requests(b"GET / HTTP/1.1\r\n" + b"a: b\r\n" * 50_000))) == 1

"""The lab's firewall rules, tried on a small copy of the lab.

Everything happens in network namespaces that only these tests use. A guest, the analyst's
computer and a server on the internet each hang on a host that forwards everything, so only the
rules can stop the guest.
"""

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.lab
LAB = Path(__file__).parents[2] / "tools" / "lab"
CHECK = [sys.executable, "-I", str(LAB / "guest_check.py")]
ANALYST, SERVER, HOST = "192.168.1.10", "203.0.113.9", "192.168.100.1"
SETTINGS = {'guests = "virbr1"': 'guests = "guests"'}
SERVE = """
import socket, sys
s = socket.create_server(("0.0.0.0", int(sys.argv[1])))
while True:
    line, _ = s.accept()
    line.sendall(b"here"); line.close()
"""
ASK = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5) as line:
        print(line.recv(10).decode())
except OSError as error:
    print("nothing")
"""


class Lab:
    def __init__(self) -> None:
        self.names = {part: f"dd{os.getpid()}{part}" for part in ("host", "guest", "desk", "web")}
        self.started: list[subprocess.Popen[bytes]] = []

    def __enter__(self) -> "Lab":
        for name in self.names.values():
            self.do("ip", "netns", "add", name)
        self.cable("guests", HOST, "guest", "192.168.100.2")
        self.cable("office", "192.168.1.5", "desk", ANALYST)
        self.cable("line", "203.0.113.1", "web", SERVER)
        self.run("host", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
        return self

    def cable(self, card: str, address: str, part: str, other: str) -> None:
        self.run("host", "ip", "link", "add", "dev", card, "type", "veth", "peer", "name", part)
        self.run("host", "ip", "link", "set", "dev", part, "netns", self.names[part])
        for where, name, own in (("host", card, address), (part, part, other)):
            self.run(where, "ip", "address", "add", f"{own}/24", "dev", name)
            self.run(where, "ip", "link", "set", "dev", name, "up")
            self.run(where, "ip", "link", "set", "dev", "lo", "up")
        self.run(part, "ip", "route", "add", "default", "via", address)

    def __exit__(self, *_: object) -> None:
        for process in self.started:
            process.kill()
            process.wait()
        for name in self.names.values():
            subprocess.run(["ip", "netns", "delete", name], check=False)

    def do(self, *command: str) -> str:
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr
        return done.stdout

    def run(self, part: str, *command: str) -> str:
        return self.do("ip", "netns", "exec", self.names[part], *command)

    def start(self, part: str, *command: str) -> None:
        inside = ["ip", "netns", "exec", self.names[part], *command]
        self.started.append(subprocess.Popen(inside, stdout=subprocess.DEVNULL))

    def serve(self, part: str, port: int) -> None:
        self.start(part, sys.executable, "-I", "-c", SERVE, str(port))

    def ask(self, part: str, address: str, port: int) -> bool:
        return "here" in self.run(part, sys.executable, "-I", "-c", ASK, address, str(port))

    def rules(self, folder: Path, **changes: str) -> None:
        text = (LAB / "firewall.nft").read_text()
        for old, new in {**SETTINGS, **changes}.items():
            assert old in text
            text = text.replace(old, new)
        path = folder / "firewall.nft"
        path.write_text(text)
        self.run("host", "nft", "-f", str(path))


@pytest.fixture
def lab() -> Iterator[Lab]:
    if os.geteuid() != 0 or not shutil.which("nft") or not shutil.which("ip"):
        pytest.fail("these tests need root, nft and ip")
    with Lab() as lab:
        for port in (22, 80, 2042):
            lab.serve("host", port)
        for part in ("desk", "web"):
            lab.serve(part, 80)
        lab.serve("web", 25)
        lab.serve("guest", 8000)
        deadline = time.monotonic() + 10
        for part, address, port in (
            ("desk", HOST, 2042),
            ("desk", SERVER, 25),
            ("web", ANALYST, 80),
        ):
            while not lab.ask(part, address, port):
                assert time.monotonic() < deadline
        yield lab


def probe(lab: Lab) -> tuple[int, str]:
    command = ["ip", "netns", "exec", lab.names["guest"], *CHECK, "probe", ANALYST]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout


def test_a_guest_reaches_nothing_but_the_sandbox(lab: Lab, tmp_path: Path) -> None:
    # Without the rules everything is open, so that the silence below means something.
    assert lab.ask("guest", ANALYST, 80)
    assert lab.ask("guest", SERVER, 80)
    assert lab.ask("guest", HOST, 22)
    assert lab.ask("host", ANALYST, 80)
    lab.rules(tmp_path)
    lab.rules(tmp_path)  # loading them again changes nothing
    assert not lab.ask("guest", ANALYST, 80)
    assert not lab.ask("guest", SERVER, 80)
    for address in (HOST, "192.168.1.5"):
        assert not lab.ask("guest", address, 22)
    assert not lab.ask("guest", "192.168.1.5", 2042)
    assert not lab.ask("host", ANALYST, 80)
    assert not lab.ask("desk", "192.168.100.2", 8000)
    # What the sandbox needs still works.
    assert lab.ask("guest", HOST, 2042)
    assert lab.ask("guest", HOST, 80)  # the simulated internet
    assert lab.ask("host", "192.168.100.2", 8000)  # the agent in the guest
    assert lab.ask("desk", HOST, 2042)  # DeadDuck asks the sandbox


def test_the_real_internet_only_through_its_own_line(lab: Lab, tmp_path: Path) -> None:
    lab.rules(tmp_path, **{'live = "none"': 'live = "line"'})
    assert lab.ask("guest", SERVER, 80)
    assert not lab.ask("guest", SERVER, 25)
    assert not lab.ask("guest", ANALYST, 80)
    assert not lab.ask("web", "192.168.100.2", 8000)


def test_rules_that_cape_adds_open_nothing(lab: Lab, tmp_path: Path) -> None:
    lab.rules(tmp_path)
    lab.run(
        "host",
        "nft",
        "add table ip filter; add chain ip filter f { type filter hook forward"
        " priority 0; }; insert rule ip filter f accept",
    )
    assert not lab.ask("guest", ANALYST, 80)


def test_traffic_that_cape_turns_around_gets_an_answer(lab: Lab, tmp_path: Path) -> None:
    lab.rules(tmp_path)
    lab.run(
        "host",
        "nft",
        "add table ip nat; add chain ip nat p { type nat hook prerouting"
        f" priority dstnat; }}; add rule ip nat p iifname guests tcp dport != 2042 dnat to {HOST}",
    )
    assert lab.ask("guest", SERVER, 80)
    assert not lab.ask("guest", SERVER, 22)  # not the host's own services


def test_the_guest_check_tells_the_truth(lab: Lab, tmp_path: Path) -> None:
    lab.start("desk", *CHECK, "listen")
    deadline = time.monotonic() + 10
    while (found := probe(lab))[0] == 0:
        assert time.monotonic() < deadline
    assert "REACHED over TCP and UDP" in found[1]
    lab.rules(tmp_path)
    code, text = probe(lab)
    assert (code, text.strip()) == (0, f"{ANALYST}: no contact")

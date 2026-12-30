"""Runs a command in a network that leads nowhere, and records what tries to leave it. Needs root.

    sudo unshare --net --mount python3 recorder.py RECORD USER COMMAND...

An ordinary run without a network would hide an attempt: it fails, and nobody hears of it. Here
every address seems to be within reach, so programs really send their first packet, and it is
written to RECORD, one line for each. The network ends in a cable to nobody.
"""

import json
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

DEVICE = "nowhere"
NAMES = "192.0.2.53"  # a server for names that does not exist
EVERYTHING = 0x0003
IP4, IP6 = 0x0800, 0x86DD
# What the system itself sends for a new device, whatever runs: it looks for its neighbours.
HOUSEKEEPING = {2: "IGMP", 58: "ICMPv6"}


def set_up() -> None:
    commands = f"""
ip link set lo up
ip link add {DEVICE} type veth peer name beyond
ip link set beyond up
ip link set {DEVICE} arp off
ip address add 192.0.2.1/24 dev {DEVICE}
ip link set {DEVICE} up
ip route add default dev {DEVICE}
"""
    if Path("/proc/net/if_inet6").exists():
        commands += f"""
ip -6 address add 2001:db8::1/64 dev {DEVICE} nodad
ip -6 route add default dev {DEVICE}
"""
    subprocess.run(["sh", "-ec", commands], check=True)
    # Otherwise names would be asked of a server on this computer, and that would look harmless.
    replace("/etc/resolv.conf", f"nameserver {NAMES}\n")
    # Ubuntu writes the computer's own name into this file, and GitHub's machines lack it. Then
    # every sudo asks the server for names, and docs/privacy.md says so.
    known = Path("/etc/hosts").read_text(encoding="utf-8")
    replace("/etc/hosts", f"{known}\n127.0.1.1 {socket.gethostname()}\n")


def replace(path: str, text: str) -> None:
    """Give a file other contents. Only this mount namespace sees them."""
    with tempfile.NamedTemporaryFile("w", encoding="utf-8") as file:
        file.write(text)
        file.flush()
        Path(file.name).chmod(0o644)
        subprocess.run(["mount", "--bind", file.name, str(Path(path).resolve())], check=True)


def describe(kind: int, packet: bytes) -> str | None:
    """Where a packet wants to go."""
    if kind == IP4:
        protocol, start = packet[9], (packet[0] & 15) * 4
        target = socket.inet_ntop(socket.AF_INET, packet[16:20])
    elif kind == IP6:
        protocol, start = packet[6], 40
        target = socket.inet_ntop(socket.AF_INET6, packet[24:40])
        if protocol == 0:  # extra options come first
            protocol, start = packet[40], 40 + (packet[41] + 1) * 8
    else:
        return f"protocol {kind:#06x}"
    if protocol in HOUSEKEEPING:
        return None
    port = struct.unpack("!H", packet[start + 2 : start + 4])[0] if protocol in (6, 17) else 0
    text = f"{ {6: 'tcp', 17: 'udp'}.get(protocol, protocol) } {target} {port}"
    return (
        f"{text} {asked(packet[start + 20 :])}" if text.startswith("udp") and port == 53 else text
    )


def asked(question: bytes) -> str:
    """The name that somebody wants to look up."""
    parts = []
    while question and question[0]:
        parts.append(question[1 : question[0] + 1].decode("ascii", "replace"))
        question = question[question[0] + 1 :]
    return ".".join(parts)


def listen(line: socket.socket, found: list[str], ended: threading.Event) -> None:
    while select.select([line], [], [], 0.2)[0] or not ended.is_set():
        if select.select([line], [], [], 0)[0]:
            packet, about = line.recvfrom(65535)
            if text := describe(about[1], packet):
                found.append(text)


def main() -> int:
    record, user, *command = sys.argv[1:]
    set_up()
    found: list[str] = []
    ended = threading.Event()
    line = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(EVERYTHING))
    line.bind((DEVICE, EVERYTHING))
    listener = threading.Thread(target=listen, args=(line, found, ended))
    listener.start()
    drop = ["sudo", "--user", user, "--preserve-env"]
    done = subprocess.run([*drop, *command], check=False)
    ended.set()
    listener.join()
    line.close()
    Path(record).write_text(json.dumps(found), encoding="utf-8")
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())

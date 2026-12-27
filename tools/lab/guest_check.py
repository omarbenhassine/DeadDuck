"""Shows whether a sandbox guest can reach your computer. docs/lab.md explains how to use it.

On your computer:  python guest_check.py listen
In the guest:      python guest_check.py probe YOUR-COMPUTERS-ADDRESS [MORE ADDRESSES]

Runs with nothing but Python 3.6 or later, which every CAPE guest has.
"""

import argparse
import contextlib
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

PORT = 47321
PHRASE = b"deadduck-lab-check"
SECONDS = 3
COMMON = (22, 80, 135, 139, 443, 445, 3389, 8000, 8080)


def main(argv: "list[str] | None" = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("what", choices=["listen", "probe"])
    parser.add_argument("address", nargs="*")
    parser.add_argument("--port", type=int, default=PORT)
    asked = parser.parse_args(argv)
    if asked.what == "listen":
        listen(asked.port)
        return 0
    if not asked.address:
        parser.error("name the addresses that the guest must not reach")
    return probe(asked.address, asked.port)


def listen(port: int) -> None:
    """Answer everybody, and say who came."""
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port))  # noqa: S104 - meant to be found
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port))  # noqa: S104 - meant to be found
    tcp.listen(16)  # last, so that whoever gets through over TCP finds UDP ready too
    threading.Thread(target=_answer_udp, args=(udp,), daemon=True).start()
    say(f"Waiting on port {port}. Stop with Ctrl-C.")
    try:
        while True:
            other, address = tcp.accept()
            say(f"REACHED over TCP by {address[0]}")
            with other, contextlib.suppress(OSError):
                other.sendall(PHRASE)
    except KeyboardInterrupt:
        pass


def _answer_udp(udp: socket.socket) -> None:
    while True:
        try:
            _, address = udp.recvfrom(100)
            udp.sendto(PHRASE, address)
        except OSError:
            continue
        say(f"REACHED over UDP by {address[0]}")


def probe(addresses: "list[str]", port: int) -> int:
    """1 if a listener answered. Anything else that answers can be the simulated internet."""
    reached = False
    for address in addresses:
        with ThreadPoolExecutor(len(COMMON) + 2) as pool:
            tcp = pool.submit(_tcp, address, port)
            udp = pool.submit(_udp, address, port)
            others = [(str(number), pool.submit(_tcp, address, number)) for number in COMMON]
        ways = ["TCP"] * (tcp.result() == "listener") + ["UDP"] * udp.result()
        answers = [number for number, found in others if found.result()]
        if ways:
            reached = True
            say(
                "{}: REACHED over {}. The guest is NOT isolated.".format(
                    address, " and ".join(ways)
                )
            )
        else:
            say(f"{address}: no contact")
        if answers:
            say(
                "  Something answered on port {}. That is expected if CAPE simulates the internet,"
                " and a hole if it does not.".format(", ".join(answers))
            )
    return 1 if reached else 0


def _tcp(address: str, port: int) -> str:
    """ "listener", "other", or "" if there was no reply at all. A refusal is a reply."""
    try:
        with socket.create_connection((address, port), SECONDS) as line:
            try:
                return "listener" if line.recv(100) == PHRASE else "other"
            except OSError:
                return "other"
    except ConnectionRefusedError:
        return "other"
    except OSError:
        return ""


def _udp(address: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
        line.settimeout(SECONDS)
        try:
            line.sendto(b"?", (address, port))
            return line.recvfrom(100)[0] == PHRASE
        except OSError:
            return False


def say(text: str) -> None:
    print(text, flush=True)


if __name__ == "__main__":
    sys.exit(main())

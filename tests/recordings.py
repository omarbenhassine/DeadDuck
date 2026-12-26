"""Builds small Tracee recordings with made-up behaviour."""

import json
from typing import Any

SAMPLE = "d" * 64


def line(
    event: str, second: float, process: int, parent: int = 1, /, **given: Any
) -> dict[str, Any]:
    returned = given.pop("returned", 0)
    return {
        "timestamp": 1_800_000_000_000_000_000 + int(second * 1e9),
        "hostProcessId": process,
        "hostParentProcessId": parent,
        "processName": "sample",
        "eventName": event,
        "returnValue": returned,
        "threadEntityId": 1,
        "args": [{"name": key, "type": "any", "value": value} for key, value in given.items()],
    }


def about(**changes: Any) -> dict[str, Any]:
    row = {"deadduck_recording": 1, "name": "dropper", "sha256": SAMPLE, "arguments": ["-q"]}
    return {**row, "started": "2026-12-26 10:00:00", "seconds": 60, "ended": "time", **changes}


def program(second: float, process: int, path: str, *argv: str, **more: Any) -> dict[str, Any]:
    given = {"cmdpath": path, "pathname": path, "argv": [path, *argv], "stdin_type": "S_IFCHR"}
    return line("sched_process_exec", second, process, **{**given, **more})


def fork(second: float, process: int, child: int) -> dict[str, Any]:
    return line("sched_process_fork", second, process, child_pid=child, child_tid=child)


def remote(address: str, port: int) -> dict[str, str]:
    return {"sa_family": "AF_INET", "sin_addr": address, "sin_port": str(port)}


def dropper() -> list[dict[str, Any]]:
    """Fetches a program, starts it at every boot, runs it and removes itself."""
    question = [{"query": "bad.example.com", "query_type": "A", "query_class": "IN"}]
    asked = {"method": "GET", "host": "bad.example.com", "uri_path": "/miner"}
    return [
        about(),
        program(0, 20, "/home/dropper", "-q"),
        fork(0.5, 20, 21),
        line("net_packet_dns_request", 1, 21, 20, dns_questions=question),
        line("security_socket_connect", 1.5, 21, 20, remote_addr=remote("8.8.4.4", 80)),
        line("net_packet_http_request", 2, 21, 20, http_request=asked),
        line("magic_write", 3, 21, 20, pathname="/home/.x", bytes="f0VMRgIBAQAAAAAAAAAAAAIAPgA="),
        line("file_modification", 3.1, 21, 20, file_path="/home/.x"),
        line("chmod_common", 3.2, 21, 20, pathname="/home/.x", mode=0o755),
        line("file_modification", 4, 21, 20, file_path="/etc/cron.d/update"),
        program(5, 21, "/home/.x", "--quiet"),
        line("security_inode_unlink", 6, 20, pathname="/home/dropper"),
    ]


def written(rows: list[dict[str, Any]]) -> bytes:
    return b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in rows)

"""Reading recordings of Tracee. The recorder itself is tried in tests/lab."""

import json
from pathlib import Path
from typing import Any

import pytest

from deadduck.plugins.identify.filetype import decide
from deadduck.plugins.tracee import main as tracee
from tests import recordings
from tests.recordings import about, line, program, remote


@pytest.fixture
def read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    def read(rows: list[dict[str, Any]] | bytes) -> dict[str, Any]:
        sample = tmp_path / "sample"
        sample.write_bytes(rows if isinstance(rows, bytes) else recordings.written(rows))
        monkeypatch.setattr(tracee, "SAMPLE", sample)
        monkeypatch.setattr("deadduck_plugin.RESULT", tmp_path / "result.json")
        tracee.main()
        result: dict[str, Any] = json.loads((tmp_path / "result.json").read_text())
        return result

    return read


def claims(result: dict[str, Any]) -> dict[str, list[str]]:
    """Each claim with the targets of its events."""
    events = result["events"]
    return {
        item["claim"]: [events[piece["start"]]["target"] for piece in item["evidence"]]
        for item in result["findings"]
    }


def test_a_dropper_from_start_to_end(read: Any) -> None:
    result = read(recordings.dropper())
    assert (result["facts"]["report_on"], result["incomplete"]) == (recordings.SAMPLE, "")
    told = [
        (e["time"], e["kind"], e["action"], e["target"], e["process"]) for e in result["events"]
    ]
    assert told == [
        (0, "process", "start", "/home/dropper -q", 1),
        (1000, "network", "look-up", "bad.example.com", 1),
        (1500, "network", "connect", "8.8.4.4:80", 1),
        (2000, "network", "request", "http://bad.example.com/miner", 1),
        (3000, "file", "write", "/home/.x", 1),
        (3200, "file", "make-executable", "/home/.x", 1),
        (4000, "file", "write", "/etc/cron.d/update", 1),
        (5000, "process", "start", "/home/.x --quiet", 2),
        (6000, "file", "delete", "/home/dropper", 1),
    ]
    assert result["events"][4]["detail"] == {"times": "2", "content": "a program"}
    assert result["events"][7]["parent"] == 1
    assert claims(result) == {
        "Changes scheduled jobs": ["/etc/cron.d/update"],
        "Runs a program that it wrote itself": ["/home/.x", "/home/.x --quiet"],
        "Deletes its own file": ["/home/dropper"],
    }
    assert {(i["kind"], i["value"]) for i in result["indicators"]} == {
        ("domain", "bad.example.com"),
        ("ip", "8.8.4.4"),
        ("url", "http://bad.example.com/miner"),
    }


@pytest.mark.parametrize(
    ("row", "claim", "severity"),
    [
        (program(1, 20, "memfd:x"), "Runs a program that exists only in memory", "high"),
        (
            program(1, 20, "/usr/bin/bash", "-i", stdin_type="S_IFSOCK"),
            "Connects a command line to the network",
            "high",
        ),
        (
            program(1, 20, "/bin/sh", stdin_type=0o140777),
            "Connects a command line to the network",
            "high",
        ),
        (
            line("file_modification", 1, 20, file_path="/etc/ld.so.preload"),
            "Loads itself into every program",
            "high",
        ),
        (
            line("security_inode_rename", 1, 20, old_path="/a", new_path="/root/.bashrc"),
            "Changes what a shell runs first",
            "medium",
        ),
        (
            line("do_init_module", 1, 20, name="hide"),
            "Loads code into the operating system's core",
            "high",
        ),
        (
            line("ptrace", 1, 20, request="PTRACE_TRACEME", pid=0),
            "Checks whether a debugger is watching",
            "low",
        ),
        (
            line("process_vm_writev", 1, 20, pid=99, returned=8),
            "Writes into the memory of another process",
            "medium",
        ),
        (
            line("security_socket_listen", 1, 20, local_addr=remote("192.168.100.2", 4444)),
            "Waits for connections from outside",
            "low",
        ),
    ],
)
def test_what_each_event_says(read: Any, row: dict[str, Any], claim: str, severity: str) -> None:
    result = read([about(), program(0, 20, "/home/a"), row])
    assert [(item["claim"], item["severity"]) for item in result["findings"]] == [(claim, severity)]


def test_a_copied_program_and_a_script_count_as_written(read: Any) -> None:
    """Tracee says what was written only if it was written in the ordinary way."""
    rows = [
        about(),
        program(0, 20, "/usr/bin/bash", "/home/a.sh", cmdpath="/home/a.sh"),
        line("file_modification", 1, 20, file_path="/home/b"),
        line("security_inode_rename", 2, 20, old_path="/home/b", new_path="/home/c"),
        program(3, 21, "/home/c"),
        line("file_modification", 4, 20, file_path="/home/d.py"),
        program(5, 22, "/usr/bin/python3", "/home/d.py"),
        line("security_inode_unlink", 6, 20, pathname="/home/a.sh"),
    ]
    assert claims(read(rows)) == {
        "Runs a program that it wrote itself": [
            *("/home/c", "/home/c", "/home/d.py", "/usr/bin/python3 /home/d.py"),
        ],
        "Deletes its own file": ["/home/a.sh"],
    }


def test_harmless_things_give_no_finding(read: Any) -> None:
    rows = [
        about(),
        program(0, 20, "/home/a"),
        program(1, 21, "/usr/bin/bash", "-c", "ls", stdin_type="S_IFIFO"),
        line("security_socket_connect", 1, 20, remote_addr={"sa_family": "AF_UNIX"}),
        line("security_socket_connect", 1, 20, remote_addr=remote("127.0.0.53", 53)),
        line("security_socket_listen", 1, 20, local_addr=remote("127.0.0.1", 80)),
        line("process_vm_writev", 1, 20, pid=99, returned=-1),
        line("file_modification", 1, 20, file_path="/dev/null"),
        line("chmod_common", 1, 20, pathname="/home/b", mode=0o600),
    ]
    result = read(rows)
    assert result["findings"] == []
    assert [event["action"] for event in result["events"]] == ["start", "start"]


def test_a_quiet_run_is_not_a_pass(read: Any) -> None:
    assert "next to nothing" in read([about(), program(0, 20, "/home/a")])["incomplete"]
    assert "does not show that anything ran" in read([about()])["incomplete"]
    result = read([about(ended="tracee stopped"), *recordings.dropper()[1:]])
    assert "perhaps because the sample stopped it" in result["incomplete"]


def test_damaged_and_hostile_lines(read: Any) -> None:
    odd: list[dict[str, Any]] = [
        {"eventName": "finish", "timestamp": 1, "hostProcessId": 1},
        {"eventName": 5},
        line("sched_process_exec", 1, 20, argv="x", pathname=7),
        line("net_packet_dns_request", 1, 20, dns_questions=[5, {"query": ["x"]}]),
        line("ptrace", 1, 20, request={}, pid=2**70),
        line("security_socket_connect", 1, 20, remote_addr={"sin_addr": "nowhere", "sin_port": 1}),
        recordings.fork(1, 30, 31),
        recordings.fork(1, 31, 30),
        line("chmod_common", 2, 30, 31, pathname="/x", mode=0o777),
    ]
    result = read(recordings.written([about(sha256=5), *odd]) + b"\x00\xff\n[1]\n" + b"[" * 9999)
    assert "3 lines of the recording could not be read" in result["incomplete"]
    assert "does not say which file" in result["incomplete"]
    assert result["events"][-1]["target"] == "/x"
    assert "process" not in result["events"][-1]


def test_too_many_events_keep_the_telling_ones(read: Any) -> None:
    many = [
        line("file_modification", number, 20, file_path=f"/home/{number}")
        for number in range(1, tracee.MAX_EVENTS + 100)
    ]
    last = line("file_modification", 99_999, 20, file_path="/etc/cron.d/x")
    result = read([about(), program(0, 20, "/home/a"), *many, last])
    assert len(result["events"]) == tracee.MAX_EVENTS
    assert claims(result) == {"Changes scheduled jobs": ["/etc/cron.d/x"]}
    assert f"only {tracee.MAX_EVENTS} of" in result["incomplete"]


def test_a_recording_is_recognised() -> None:
    data = recordings.written(recordings.dropper())
    assert decide(data[:4096], data, "json", "code", 0.9) == "sandbox/tracee"
    bare = data.partition(b"\n")[2]
    assert decide(bare[:4096], bare, "json", "code", 0.9) == "sandbox/tracee"
    other = b'{"timestamp":1,"text":"threadEntityId"}\n'
    assert decide(other, other, "json", "code", 0.9) != "sandbox/tracee"

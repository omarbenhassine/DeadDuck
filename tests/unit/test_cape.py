import json
import random
from typing import Any

import pytest

from deadduck.core.model import Event, EventKind
from deadduck.core.results import CheckedResult, check_result
from deadduck.plugins.cape import main as cape
from deadduck.plugins.cape.calls import lighter
from deadduck.plugins.identify.filetype import CAPE, decide
from tests.sandbox import CHILD, SAMPLE, call, report, written

from .test_results import MANIFEST, SHA


def read(data: bytes) -> CheckedResult:
    """What DeadDuck accepts of the result."""
    made = cape.Report(data, json.loads(data, object_hook=lighter))
    made.read()
    result = made.result
    table = {
        "contract": 1,
        "incomplete": "; ".join(result._incomplete),
        "facts": result.facts,
        "findings": result._findings,
        "indicators": result._indicators,
        "events": result._events,
    }
    checked = check_result(json.dumps(table).encode(), MANIFEST, SHA, len(data))
    assert checked.dropped == ()
    return checked


def told(events: tuple[Event, ...]) -> list[tuple[int | None, int | None, str, str]]:
    return [(e.time, e.process, f"{e.kind} {e.action}", e.target) for e in events]


def test_events_are_in_order_and_know_their_process() -> None:
    result = read(written(report()))
    run_key = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    assert told(result.events) == [
        (0, 1, "process start", '"C:\\invoice.exe"'),
        (2100, 2, "process start", CHILD),
        (2500, 1, "process inject", "process 30"),
        (3500, 2, "network look-up", "bad.example.com"),
        (4500, 2, "network connect", "198.51.100.7:80"),
        (5500, 2, "file write", "C:\\Users\\a\\b.exe"),
        (6500, 2, "registry write", run_key),
        (8500, 2, "process launch", "C:\\b.exe"),
        (None, None, "network look-up", "bad.example.com"),
        (None, None, "network look-up", "7.100.51.198.in-addr.arpa"),
        (None, None, "network request", "http://bad.example.com/a.ps1"),
        (None, None, "network connect", "8.8.4.4:443"),
        (None, None, "network connect", "10.0.2.2:445"),
    ]
    assert result.events[1].parent == 1
    assert result.events[2].detail == {"into": "2"}
    assert result.events[3].detail == {"result": "failed"}
    assert result.events[5].detail == {"times": "2"}
    assert result.incomplete == ""


def test_signatures_point_to_events_and_to_the_report() -> None:
    data = written(report())
    result = read(data)
    serious, small = result.findings
    assert (serious.severity, serious.confidence) == ("high", "low")
    assert serious.claim == "CAPE: Installs itself for autorun [cape/persistence_autorun]"
    assert serious.attack == ("T1547.001", "T1547")
    event, place = serious.evidence
    assert result.events[event.start].kind is EventKind.REGISTRY
    assert place.length
    assert data[place.start :][: place.length] == b'"persistence_autorun"'
    assert small.severity == "low"


def test_indicators_leave_out_the_sandbox() -> None:
    assert {(i.kind, i.value) for i in read(written(report())).indicators} == {
        ("domain", "bad.example.com"),
        ("url", "http://bad.example.com/a.ps1"),
        ("ip", "8.8.4.4"),
        ("sha256", "d" * 64),
    }


def test_facts() -> None:
    facts = read(written(report())).facts
    assert facts["report_on"] == SAMPLE
    assert facts["dropped"] == [{"name": "C:\\b.exe", "sha256": "d" * 64, "type": ""}]
    assert (facts["machine"], facts["network"], facts["score"]) == ("win10", "none", 7.5)


def test_a_configuration_is_proof_and_named_once() -> None:
    config = {"Family": {"C2": ["8.8.4.4:4444"]}, "_associated_config_hashes": [{}]}
    data = written(
        report(
            CAPE={"configs": [config], "payloads": []},
            detections=[{"family": "family"}, {"family": "Other"}],
        )
    )
    result = read(data)
    weights = {f.claim: (f.severity, f.confidence) for f in result.findings[:2]}
    assert weights == {
        "CAPE read the configuration of the malware Family out of the sample": ("high", "high"),
        "CAPE recognised the malware Other": ("high", "medium"),
    }
    assert result.facts["configurations"] == {"Family": '{"C2": ["8.8.4.4:4444"]}'}


def test_too_much_is_cut_and_said() -> None:
    made = report()
    [first, _] = made["behavior"]["processes"]
    first["calls"] = [
        call(n, "05,000", "NtWriteFile", HandleName=f"C:\\{n}") for n in range(12_000)
    ] + [call(12_000, "06,000", "CreateServiceW", ServiceName="late")]
    made["network"]["dns"] = [{"request": f"a{n}.example.com"} for n in range(3000)]
    made["dropped"] = [{"name": "x", "sha256": f"{n:064x}"} for n in range(300)]
    result = read(written(made))
    assert len(result.events) == cape.MAX_EVENTS + cape.MAX_TRAFFIC
    assert "late" in {event.target for event in result.events}
    for part in ("events were kept", "network events", "of 300 dropped", "addresses and hashes"):
        assert part in result.incomplete


@pytest.mark.parametrize("made", [{}, {"info": 1, "behavior": [], "signatures": {}, "target": 1}])
def test_a_report_without_anything_says_so(made: dict[str, Any]) -> None:
    result = read(written(made))
    assert "no record of what the processes did" in result.incomplete
    assert "does not say which file" in result.incomplete


def test_processes_that_name_each_other_as_parent() -> None:
    made = report()
    for item in made["behavior"]["processes"]:
        item["parent_id"] = 50 - item["process_id"]
    parents = [e.parent for e in read(written(made)).events if e.action == "start"]
    assert parents == [None, 1]


def test_nonsense_anywhere_is_survived() -> None:
    noise = random.Random(1)  # noqa: S311
    junk: list[Any] = [
        None,
        True,
        -1,
        10**30,
        1e308,
        "",
        "x" * 9000,
        "\ud800",
        [],
        [[1]],
        {},
        {"a": {}},
    ]

    def spoil(value: Any) -> Any:
        if noise.random() < 0.04:
            return noise.choice(junk)
        if isinstance(value, dict):
            return {key: spoil(item) for key, item in value.items()}
        return [spoil(item) for item in value] if isinstance(value, list) else value

    for _ in range(400):
        spoiled = spoil(report())
        if isinstance(spoiled, dict):
            read(written(spoiled))


def test_a_report_is_recognised() -> None:
    data = written(report())
    assert decide(data[:1000], data, "json", "code", 0.9) == "sandbox/cape"
    assert decide(b'{"info": 1}', b'{"info": 1}', "json", "code", 0.9) == "text/json"
    script = b"{ // " + b"".join(CAPE) + b"\n eval('x') }"
    assert decide(script, script, "javascript", "code", 0.9) == "script/javascript"


def alone(*calls: Any, signatures: Any = (), duration: int = 200) -> CheckedResult:
    """A report on one process that made these calls."""
    made = report(network={}, signatures=list(signatures))
    [_, first] = made["behavior"]["processes"]
    first["calls"] = list(calls)
    made["behavior"]["processes"] = [first]
    made["info"]["duration"] = duration
    return read(written(made))


def test_a_quiet_run_does_not_pass_for_a_harmless_file() -> None:
    result = alone(call(0, "01,000", "NtReadFile", HandleName="C:\\a"))
    assert "did next to nothing in the sandbox" in result.incomplete
    assert result.findings == ()
    looks = {"name": "antivm_vbox_files", "description": "Looks for VirtualBox", "severity": 2}
    result = alone(signatures=[looks])
    assert result.facts["evasion"] == ["Looks for VirtualBox"]
    [_, quiet] = result.findings
    assert (quiet.claim[:19], quiet.severity) == ("Looks for a sandbox", "medium")
    assert [piece.kind.value for piece in quiet.evidence] == ["event", "offset"]
    busy = alone(call(0, "01,000", "NtWriteFile", HandleName="C:\\a"), signatures=[looks])
    assert (busy.incomplete, len(busy.findings)) == ("", 1)


def sleep(milliseconds: Any, status: str = "") -> Any:
    return call(0, "01,000", "NtDelayExecution", Milliseconds=milliseconds, Status=status)


def test_long_sleeps() -> None:
    write = call(1, "02,000", "NtWriteFile", HandleName="C:\\a")
    result = alone(sleep("150000"), sleep("150000"), write)
    assert "asked to sleep for 300 seconds" in result.incomplete
    [finding] = result.findings
    assert result.events[finding.evidence[0].start].target == "150 seconds"
    # What the sandbox cut short hides nothing, and short waits are ordinary.
    skipped = alone(sleep("600000", "Skipped"), write)
    assert (skipped.incomplete, len(skipped.findings)) == ("", 1)
    for value in ("29999", "x", "-1", None, 10**30):
        result = alone(sleep(value), write)
        assert (result.incomplete, result.findings) == ("", ())

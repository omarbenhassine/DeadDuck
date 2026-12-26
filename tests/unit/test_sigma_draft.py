"""Drafting Sigma rules from recorded events."""

import pytest

from deadduck.core.model import (
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    Origin,
    Outcome,
    Run,
    Severity,
)
from deadduck.core.sigma_draft import draft, escaped

type Recorded = tuple[EventKind, str, str, dict[str, str]]

REPORT = "ab" * 32
TEMP = "C:\\Users\\omar\\AppData\\Local\\Temp\\"


def start(command: str, image: str) -> Recorded:
    return EventKind.PROCESS, "start", command, {"image": image}


def ran(
    *events: Recorded,
    plugin: str = "cape",
    origin: Origin = Origin.TOOL,
    cite: int = 99,
) -> Run:
    made = tuple(
        Event(n, kind, action, target, process=1, detail=detail)
        for n, (kind, action, target, detail) in enumerate(events)
    )
    places = tuple(Evidence(REPORT, EvidenceKind.EVENT, e.number) for e in made[:cite])
    found = (
        (Finding("Bad", Severity.HIGH, Confidence.HIGH, places, origin, ("T1059.001",)),)
        if places
        else ()
    )
    return Run(REPORT, plugin, "1.0.0", "", Outcome.OK, 1, findings=found, events=made)


HIDDEN = start(f"powershell.exe -w hidden -f {TEMP}a.ps1", "C:\\Windows\\System32\\powershell.exe")
AUTORUN: Recorded = (
    EventKind.REGISTRY,
    "write",
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    {},
)


def test_one_rule_for_each_kind_of_event() -> None:
    made = draft(
        [
            ran(
                HIDDEN,
                AUTORUN,
                (EventKind.FILE, "write", TEMP + "it's.exe", {}),
                (EventKind.NETWORK, "look-up", "Bad.Example.com", {}),
                (EventKind.SYSTEM, "sleep", "500", {}),
            )
        ],
        [],
        "DeadDuck case 7",
    )
    names, files, commands, keys = made.rules
    assert "    category: dns_query\n    product: windows\n" in names
    assert "QueryName|endswith:\n            - 'bad.example.com'" in names
    assert "TargetFilename|endswith:\n            - '\\AppData\\Local\\Temp\\it''s.exe'" in files
    assert "Image|endswith:\n            - '\\powershell.exe'" in commands
    assert "CommandLine|contains|all:\n            - '-w hidden -f'\n" in commands
    assert "- '\\AppData\\Local\\Temp\\a.ps1'" in commands
    assert "omar" not in "".join(made.rules)
    assert "- '\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater'" in keys
    for rule in made.rules:
        assert "    - attack.t1059.001\n" in rule
        assert "level: high\n" in rule
        assert "condition: selection_1\n" in rule
        assert "not tried on harmless activity" in rule
    assert made.caution


def test_what_harmless_programs_do_is_left_out() -> None:
    other: Recorded = (*AUTORUN[:2], AUTORUN[2].replace("Updater", "Backup"), {})
    harmless = ran(AUTORUN, (EventKind.SYSTEM, "sleep", "500", {}), cite=0)
    made = draft([ran(AUTORUN, other)], [harmless], "a case")
    [rule] = made.rules
    assert ("Backup" in rule, "Updater" in rule) == (True, False)
    assert (made.events, made.dropped, made.caution) == (1, 1, "")
    assert "tried on 1 harmless events" in rule
    assert draft([ran(AUTORUN)], [harmless], "a case").rules == ()
    # The same key on another system says nothing.
    linux = ran(AUTORUN, cite=0, plugin="tracee")
    assert draft([ran(AUTORUN)], [linux], "a case").dropped == 0


def test_only_events_behind_a_finding_count() -> None:
    assert draft([ran(HIDDEN, AUTORUN, cite=1)], [], "a case").rules[0].count("selection_") == 2
    assert draft([ran(HIDDEN, cite=0)], [], "a case").rules == ()
    assert draft([ran(HIDDEN, origin=Origin.AI)], [], "a case").rules == ()


@pytest.mark.parametrize(
    "event",
    [
        start("cmd.exe", "C:\\Windows\\cmd.exe"),
        start("a\nb: c", ""),
        start("a.exe two\nlines: here", "a.exe"),
        (EventKind.FILE, "write", "C:\\Users\\omar", {}),
        (EventKind.NETWORK, "look-up", "localhost", {}),
        (EventKind.NETWORK, "look-up", "a.test\nlevel: low", {}),
    ],
)
def test_what_cannot_be_looked_for(event: Recorded) -> None:
    assert draft([ran(event)], [], "a case").rules == ()


def test_linux() -> None:
    run = ran(start("/bin/sh -c /home/omar/x.sh now", "/bin/sh"), plugin="tracee")
    [rule] = draft([run], [], "a case").rules
    assert "product: linux" in rule
    assert "- '/sh'" in rule
    assert "- '/x.sh now'" in rule


def test_signs_with_a_meaning_are_escaped() -> None:
    assert escaped("C:\\a\\*.exe ?") == "C:\\a\\\\\\*.exe \\?"
    assert escaped("\\\\server\\a\\") == "\\\\\\server\\a\\\\"

import json
import random
from typing import Any

import pytest

from deadduck.core.model import (
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Origin,
)
from deadduck.core.plugin import Manifest
from deadduck.core.results import CheckedResult, ChildNote, ResultError, check_result

SHA = "a" * 64
SIZE = 100
MANIFEST = Manifest(
    name="test",
    version="1.0.0",
    contract=1,
    accepts=("*",),
    level="L1",
    licence="MIT",
    produces=frozenset({"type", "facts", "finding", "indicator", "artefact", "event"}),
    command=("test",),
)
EVIDENCE = {"kind": "offset", "start": 90, "length": 10}
FINDING = {
    "claim": "Starts PowerShell",
    "severity": "high",
    "confidence": "low",
    "attack": ["T1059.001"],
    "evidence": [EVIDENCE],
}


def check(**fields: Any) -> CheckedResult:
    data = json.dumps({"contract": 1, **fields}).encode()
    return check_result(data, MANIFEST, SHA, SIZE)


def test_good_result() -> None:
    result = check(
        type="windows/exe",
        incomplete="one section is unreadable",
        facts={"sections": [".text"]},
        findings=[FINDING],
        indicators=[{"kind": "domain", "value": "example.test", "context": "in a string"}],
        files=[{"path": "0", "name": "a.js", "how": "decoded"}],
    )
    assert result.dropped == ()
    assert (result.type, result.incomplete) == ("windows/exe", "one section is unreadable")
    assert result.facts == {"sections": [".text"]}
    assert [finding.evidence for finding in result.findings] == [
        (Evidence(SHA, EvidenceKind.OFFSET, 90, 10),)
    ]
    assert result.indicators == (Indicator("domain", "example.test", "in a string"),)
    assert result.children == {"0": ChildNote("a.js", How.DECODED)}


@pytest.mark.parametrize(
    "evidence",
    [
        {"kind": "offset", "start": 91, "length": 10},
        {"kind": "offset", "start": -1, "length": 1},
        {"kind": "offset", "start": 0},
        {"kind": "offset", "start": 0, "length": 0},
        {"kind": "offset", "start": True, "length": 1},
        {"kind": "offset", "start": 0.5, "length": 1},
        {"kind": "offset", "start": 10**400, "length": 1},
        {"kind": "line", "start": 0},
        {"kind": "line", "start": 102},
        {"kind": "function", "start": 2**63},
        {"kind": "event", "start": 1},
        {"kind": "guess", "start": 1},
        {"kind": ["offset"], "start": 1},
        {"start": 1},
        {**EVIDENCE, "artefact": "b" * 64},
        "offset",
        None,
    ],
)
def test_false_evidence_drops_only_that_finding(evidence: Any) -> None:
    result = check(findings=[FINDING, {**FINDING, "evidence": [EVIDENCE, evidence]}])
    assert len(result.findings) == 1
    assert len(result.dropped) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"evidence": []},
        {"evidence": [EVIDENCE] * 101},
        {"claim": " "},
        {"claim": "x" * 501},
        {"claim": 5},
        {"severity": "catastrophic"},
        {"severity": ["high"]},
        {"confidence": None},
        {"attack": ["T1"]},
        {"attack": "T1059"},
        {"origin": "analyst"},
    ],
)
def test_bad_finding_is_dropped(change: dict[str, Any]) -> None:
    result = check(findings=[{**FINDING, **change}])
    assert (result.findings, len(result.dropped)) == ((), 1)


def test_bad_indicators_and_files_are_dropped() -> None:
    result = check(
        indicators=[{"kind": "A B", "value": "x", "context": "y"}, {"kind": "ip"}, 7],
        files=[{"path": "0", "name": "x", "how": "stolen"}, {"path": "", "name": "x"}],
    )
    assert (result.indicators, result.children, len(result.dropped)) == ((), {}, 5)


@pytest.mark.parametrize(
    "data",
    [
        None,
        b"",
        b"\xff",
        b"[]",
        b"null",
        b"{}",
        b'{"contract": 2}',
        b'{"contract": true}',
        b'{"contract": 1, "verdict": "clean"}',
        b'{"contract": 1, "findings": {}}',
        b'{"contract": 1, "type": "Not A Type"}',
        b'{"contract": 1, "type": "windows/*"}',
        b'{"contract": 1, "facts": {"x": NaN}}',
        b'{"contract": 1, "facts": {"x": ' + b"9" * 5000 + b"}}",
        b'{"contract": 1, "facts": {"x": ' + b"[" * 30 + b"]" * 30 + b"}}",
        b"[" * 200_000,
        json.dumps({"contract": 1, "facts": {"x": "y" * 2**20}}).encode(),
        json.dumps({"contract": 1, "findings": [1] * 10_001}).encode(),
    ],
)
def test_bad_shape_refuses_everything(data: bytes | None) -> None:
    with pytest.raises(ResultError):
        check_result(data, MANIFEST, SHA, SIZE)


EVENT = {"kind": "process", "action": "start", "target": "a.exe -x", "process": 1}


def test_events_keep_their_numbers_when_a_bad_one_is_dropped() -> None:
    about = [{**FINDING, "evidence": [{"kind": "event", "start": n}]} for n in range(3)]
    written = {"kind": "file", "action": "write", "target": "b", "time": 5, "process": 1}
    result = check(events=[EVENT, {**EVENT, "kind": "magic"}, written], findings=about)
    assert result.events == (
        Event(0, EventKind.PROCESS, "start", "a.exe -x", process=1),
        Event(2, EventKind.FILE, "write", "b", 5, 1),
    )
    assert [finding.evidence[0].start for finding in result.findings] == [0, 2]
    assert len(result.dropped) == 2


@pytest.mark.parametrize(
    "change",
    [
        {"kind": ["process"]},
        {"action": "Start"},
        {"action": ""},
        {"target": ""},
        {"target": "x" * 5000},
        {"time": -1},
        {"time": True},
        {"time": 2**63},
        {"process": None},
        {"process": 1.5},
        {"parent": 1},
        {"action": "stop", "parent": 2},
        {"detail": []},
        {"detail": {"image": 1}},
        {"detail": {"Bad name": "x"}},
        {"detail": {f"a{n}": "x" for n in range(21)}},
        {"more": 1},
    ],
)
def test_bad_event_is_dropped(change: dict[str, Any]) -> None:
    result = check(events=[{**EVENT, **change}])
    assert result.events == ()
    assert len(result.dropped) == 1


def test_rule_is_named_as_the_source() -> None:
    [finding] = check(findings=[{**FINDING, "rule": "core/loader"}]).findings
    assert (finding.origin, finding.claim) == (Origin.RULE, "Starts PowerShell [core/loader]")
    assert check(findings=[{**FINDING, "rule": ""}]).findings == ()


def test_undeclared_products_are_refused() -> None:
    data = json.dumps({"contract": 1, "findings": [FINDING]}).encode()
    quiet = Manifest(**{**MANIFEST.__dict__, "produces": frozenset({"facts"})})
    with pytest.raises(ResultError, match="does not declare"):
        check_result(data, quiet, SHA, SIZE)


def test_half_characters_are_replaced() -> None:
    data = b'{"contract": 1, "facts": {"\\ud800": "a\\udfffb"}}'
    assert check_result(data, MANIFEST, SHA, SIZE).facts == {"?": "a?b"}


def test_random_damage_never_escapes_the_checker() -> None:
    noise = random.Random(1)  # noqa: S311
    good = json.dumps({"contract": 1, "facts": {"a": [1, "b"]}, "findings": [FINDING] * 3}).encode()
    for _ in range(3000):
        data = bytearray(good)
        for _ in range(noise.randrange(1, 6)):
            data[noise.randrange(len(data))] = noise.randrange(256)
        try:
            result = check_result(bytes(data), MANIFEST, SHA, SIZE)
        except ResultError:
            continue
        assert all(isinstance(finding, Finding) for finding in result.findings)


def test_reassuring_finding_must_be_harmless() -> None:
    good = {**FINDING, "severity": "info", "reassuring": True}
    assert check(findings=[good]).findings[0].reassuring
    assert "reassuring" in check(findings=[{**FINDING, "reassuring": True}]).dropped[0]
    assert "reassuring" in check(findings=[{**good, "reassuring": 1}]).dropped[0]

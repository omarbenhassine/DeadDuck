import hashlib
import io
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from deadduck.core.model import (
    Appearance,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Job,
    JobState,
    Origin,
    Outcome,
    Result,
    Run,
    Severity,
)
from deadduck.core.schedule import CaseLimits
from deadduck.core.text import printable
from deadduck.core.verdict import Next, assess, judge, root_causes

from .test_schedule import ALL, DEEP, IDENTIFY, INSPECT, UNPACK, Bench

A, B = "a" * 64, "b" * 64
QUICK = [IDENTIFY, INSPECT, UNPACK]


def found(
    number: int,
    severity: str = "high",
    confidence: str = "medium",
    attack: tuple[str, ...] = (),
    start: int | None = None,
    file: str = A,
    **more: object,
) -> Finding:
    place = Evidence(file, EvidenceKind.OFFSET, number * 100 if start is None else start, 10)
    return Finding(
        f"claim {number}",
        Severity(severity),
        Confidence(confidence),
        (place,),
        attack=attack,
        id=number,
        **more,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    ("findings", "gaps", "result", "confidence", "reasons"),
    [
        ([], [], "no-threat-found", "medium", ()),
        ([], ["x"], "unknown", "low", ()),
        ([found(1, "low", "high")], [], "no-threat-found", "medium", ()),
        ([found(1, "medium")], [], "no-threat-found", "low", (1,)),
        ([found(1, "medium")], ["x"], "unknown", "low", (1,)),
        ([found(1, "medium"), found(2, "medium")], [], "suspicious", "low", (1, 2)),
        ([found(1)], [], "suspicious", "low", (1,)),
        ([found(1, "medium"), found(2)], ["x"], "suspicious", "medium", (2, 1)),
        ([found(n, "medium", "high") for n in range(1, 9)], [], "suspicious", "medium", None),
        ([found(1), found(2), found(3)], [], "malicious", "medium", (1, 2, 3)),
        ([found(1, "high", "high")], ["x"], "malicious", "high", (1,)),
        ([found(1, "high", "high", origin=Origin.AI)], [], "no-threat-found", "medium", ()),
    ],
)
def test_each_verdict(
    findings: list[Finding],
    gaps: list[str],
    result: str,
    confidence: str,
    reasons: tuple[int, ...] | None,
) -> None:
    verdict = judge(findings, gaps)
    assert (verdict.result, verdict.confidence) == (result, confidence)
    assert verdict.not_checked == tuple(gaps)
    if reasons is not None:
        assert verdict.reasons_for == reasons


def test_one_root_cause_counts_once() -> None:
    same_bytes = [found(n, start=500 + n) for n in range(1, 6)]
    assert [f.id for f in root_causes(same_bytes)] == [1]
    same_method = [found(1, attack=("T1027.002",)), found(2, attack=("T1027", "T1105"))]
    assert [f.id for f in root_causes(same_method)] == [1]
    chain = [found(1, attack=("T1",)), found(2, attack=("T2",)), found(3, attack=("T1", "T2"))]
    assert [f.id for f in root_causes(chain)] == [1]
    interpreters = [found(1, attack=("T1059.001", "T1105")), found(2, attack=("T1059.007",))]
    assert len(root_causes(interpreters)) == 2
    # The same position in two files is not the same place.
    assert len(root_causes([found(1, start=5), found(2, start=5, file=B)])) == 2
    # Nor is a small part of a large one, such as a finding about the whole file.
    whole = Finding(
        "whole",
        Severity.HIGH,
        Confidence.MEDIUM,
        (Evidence(A, EvidenceKind.OFFSET, 0, 100_000),),
        id=9,
    )
    assert len(root_causes([found(1), found(2), whole])) == 3


def test_findings_about_the_same_event_count_once() -> None:
    def event(number: int, start: int) -> Finding:
        place = Evidence(A, EvidenceKind.EVENT, start)
        return Finding(f"claim {number}", Severity.HIGH, Confidence.HIGH, (place,), id=number)

    assert [f.id for f in root_causes([event(1, 7), event(2, 7), event(3, 8)])] == [1, 3]


def test_reassurance_is_shown_but_changes_nothing() -> None:
    signed = found(2, "info", "medium", reassuring=True)
    verdict = judge([found(1), signed], [])
    assert (verdict.result, verdict.reasons_against) == (Result.SUSPICIOUS, (2,))


def test_thousands_of_claims_do_not_stall() -> None:
    started = time.monotonic()
    many = [found(n, "medium") for n in range(1, 10_000)]
    assert judge([*many, found(10_000, "high", "high")], []).result is Result.MALICIOUS
    assert time.monotonic() - started < 5


@pytest.fixture
def bench(tmp_path: Path) -> Iterator[Bench]:
    bench = Bench(tmp_path)
    yield bench
    bench.db.close()


def test_quick_pass_then_slow_pass(bench: Bench) -> None:
    case = bench.case("zip(a,b)")
    early = assess(bench.db, case.id, ALL)
    assert (early.verdict.result, early.advice) == (Result.UNKNOWN, Next.CONTINUE)
    bench.scheduler().run(case)
    quick = assess(bench.db, case.id, ALL)
    assert quick.verdict.result is Result.UNKNOWN
    assert quick.verdict.not_checked == ("2 files: deep has not run (a slower check)",)
    bench.scheduler().run(case, slow=True)
    done = assess(bench.db, case.id, ALL)
    assert (done.verdict.result, done.advice) == (Result.NO_THREAT_FOUND, Next.NONE)
    bench.db.save_verdict(case.id, done.verdict)
    assert bench.db.verdicts(case.id) == [done.verdict]


@pytest.mark.parametrize("outcome", [Outcome.FAILED, Outcome.TIMED_OUT, Outcome.INCOMPLETE])
def test_a_check_that_fails_is_never_hidden(bench: Bench, outcome: Outcome) -> None:
    bench.analyser.outcomes["inspect", "b"] = outcome
    case = bench.case("zip(a,b)")
    bench.scheduler(plugins=QUICK).run(case)
    assessment = assess(bench.db, case.id, QUICK)
    assert assessment.verdict.result is Result.UNKNOWN
    [line] = assessment.verdict.not_checked
    assert line.startswith("b: inspect ")


def test_file_without_a_check_and_held_file(bench: Bench) -> None:
    case = bench.case("zip(a)")
    bench.scheduler(plugins=[IDENTIFY]).run(case)
    assessment = assess(bench.db, case.id, [IDENTIFY])
    expected = "top: no detailed check exists for this kind of file (archive/zip)"
    assert assessment.verdict.not_checked == (expected,)
    assert assessment.advice is Next.MANUAL

    deep = bench.case("zip(zip(c))")
    bench.scheduler(CaseLimits(depth=1), plugins=QUICK).run(deep)
    assessment = assess(bench.db, deep.id, QUICK)
    assert (assessment.verdict.result, assessment.advice) == (Result.UNKNOWN, Next.LIMITS)
    assert "more than 1 levels deep" in assessment.verdict.not_checked[0]


def test_cancelled_work_is_a_gap(bench: Bench) -> None:
    case = bench.case("a")
    bench.scheduler(plugins=[*QUICK, DEEP]).run(case)
    bench.db.move_jobs(case.id, JobState.WAITING, JobState.CANCELLED)
    [line] = assess(bench.db, case.id, ALL).verdict.not_checked
    assert line == "top: deep has not run (stopped by the analyst)"


def test_names_from_a_sample_cannot_disturb_the_screen() -> None:
    assert printable("a\x1b[2J\u202egpj.exe\n") == "a\\u{1b}[2J\\u{202e}gpj.exe\\u{a}"
    assert printable("é 日本") == "é 日本"
    assert printable("x" * 500, 10) == "x" * 9 + "…"


def test_a_missing_password_is_the_first_thing_to_ask_for(bench: Bench) -> None:
    case = bench.case("zip(a)")
    top = bench.db.appearances(case.id)[0].artefact
    [identify, unpack] = [plugin for plugin in QUICK if plugin is not INSPECT]
    bench.scheduler(plugins=[identify]).run(case)
    bench.db.add_jobs([Job(case.id, top, unpack.name, "1.0.0", "locked")])
    job = bench.db.next_job(case.id, [unpack.name])
    assert job is not None
    locked = Run(
        top,
        unpack.name,
        "1.0.0",
        "locked",
        Outcome.INCOMPLETE,
        1.0,
        "1 of 1 files are password-protected, and no password fits",
        findings=(replace(found(1), evidence=(Evidence(top, EvidenceKind.OFFSET, 0, 1),)),),
    )
    bench.db.finish_job(job, locked, None, [])
    assessment = assess(bench.db, case.id, QUICK)
    assert (assessment.verdict.result, assessment.advice) == (Result.SUSPICIOUS, Next.PASSWORD)
    # Running it again with the right password closes the gap.
    bench.scheduler(plugins=QUICK).run(case)
    assert assess(bench.db, case.id, QUICK).verdict.result is Result.NO_THREAT_FOUND


@pytest.mark.parametrize(
    ("about", "result"),
    [("the sample", Result.MALICIOUS), ("another file", Result.UNKNOWN), ("", Result.UNKNOWN)],
)
def test_a_report_counts_only_for_files_in_the_case(
    bench: Bench, about: str, result: Result
) -> None:
    case = bench.case("the sample")
    report = bench.store.add(io.BytesIO(b"report"), 100)
    bench.db.add_artefact(case.id, report, Appearance(report.sha256, "report.json"))
    bench.scheduler().run(case, slow=True)
    job = next(
        job
        for job in bench.db.jobs(case.id)
        if (job.artefact, job.plugin) == (report.sha256, "inspect")
    )
    place = Evidence(report.sha256, EvidenceKind.OFFSET, 0, 1)
    bad = Finding("Bad", Severity.HIGH, Confidence.HIGH, (place,))
    sha256 = hashlib.sha256(about.encode()).hexdigest() if about else ""
    facts = {"report_on": sha256}
    run = Run(
        report.sha256, "inspect", "2", job.settings, Outcome.OK, 1, findings=(bad,), facts=facts
    )
    bench.db.finish_job(job, run, None, [])
    verdict = assess(bench.db, case.id, ALL).verdict
    assert verdict.result is result
    assert any("not in this case" in gap for gap in verdict.not_checked) is (
        result is Result.UNKNOWN
    )

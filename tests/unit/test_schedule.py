"""The scheduler, with a stand-in for the analyser that needs no Docker.

Files are described by their own text: "zip(a,b)" contains two files, and "a" is a plain one.
"""

import io
import json
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.database import Database
from deadduck.core.model import Appearance, Artefact, Case, Child, How, JobState, Outcome, Run
from deadduck.core.plugin import Manifest
from deadduck.core.schedule import CaseBusyError, CaseLimits, Progress, Scheduler, StoppedError
from deadduck.core.store import Store
from deadduck.core.worker import WorkerError


def plugin(name: str, *accepts: str, produces: str = "finding", **more: Any) -> Manifest:
    return Manifest(
        name=name,
        version="1.0.0",
        contract=1,
        accepts=accepts,
        level="L1",
        licence="MIT",
        produces=frozenset({produces}),
        command=("run",),
        **more,
    )


IDENTIFY = plugin("identify", "*", produces="type")
UNPACK = plugin("unpack", "archive/*", produces="artefact")
INSPECT = plugin("inspect", "text/*")
DEEP = plugin("deep", "text/*", slow=True)
DECOMPILE = plugin("ghidra", "text/*", produces="artefact", slow=True, on_request=True)
ALL = [DEEP, DECOMPILE, INSPECT, UNPACK, IDENTIFY]


def split(text: str) -> list[str]:
    """The parts of "a,zip(b,c)" that are separated by outer commas."""
    parts, depth = [""], 0
    for letter in text:
        depth += {"(": 1, ")": -1}.get(letter, 0)
        if letter == "," and depth == 0:
            parts.append("")
        else:
            parts[-1] += letter
    return parts


class FakeAnalyser:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.calls: list[tuple[str, str]] = []
        self.before: Callable[[str, str], None] = lambda name, text: None
        self.outcomes: dict[tuple[str, str], Outcome] = {}
        self.stopped = threading.Event()

    def stop(self) -> None:
        self.stopped.set()

    def settings(self, manifest: Manifest, options: Mapping[str, Any] | None = None) -> str:
        return json.dumps([manifest.version, dict(options or {})])

    def run(
        self, manifest: Manifest, artefact: Artefact, options: Mapping[str, Any] | None = None
    ) -> Analysis:
        text = b"".join(self.store.read(artefact.sha256)).decode()
        self.calls.append((manifest.name, text))
        self.before(manifest.name, text)
        outcome = self.outcomes.get((manifest.name, text), Outcome.OK)
        run = Run(
            artefact.sha256,
            manifest.name,
            manifest.version,
            self.settings(manifest, options),
            outcome,
            0.0,
        )
        packed = text.startswith("zip(")
        if manifest.name == "identify" and outcome is Outcome.OK:
            return Analysis(run, "archive/zip" if packed else "text/plain")
        if manifest.name == "unpack":
            return Analysis(
                run,
                children=tuple(
                    Child(self.store.add(io.BytesIO(part.encode()), 1000), part[:9], How.EXTRACTED)
                    for part in split(text[4:-1])
                ),
            )
        if manifest.name == "ghidra" and outcome is Outcome.OK:
            code = self.store.add(io.BytesIO(f"code of {text}".encode()), 1000)
            return Analysis(run, children=(Child(code, "decompiled.c", How.DECOMPILED),))
        return Analysis(run)


class Bench:
    def __init__(self, folder: Path) -> None:
        self.db = Database(folder / "cases.db")
        self.store = Store(folder / "samples", bytes(32))
        self.analyser = FakeAnalyser(self.store)

    def case(self, text: str) -> Case:
        case = self.db.create_case(text[:20])
        top = self.store.add(io.BytesIO(text.encode()), 10_000)
        self.db.add_artefact(case.id, top, Appearance(top.sha256, "top"))
        return case

    def scheduler(
        self, limits: CaseLimits | None = None, plugins: list[Manifest] = ALL, **more: Any
    ) -> Scheduler:
        return Scheduler(self.db, cast(Analyser, self.analyser), plugins, limits, **more)

    def counts(self, case: Case) -> dict[str, int]:
        return {s.value: n for s in JobState if (n := self.db.count_jobs(case.id, s))}


@pytest.fixture
def bench(tmp_path: Path) -> Iterator[Bench]:
    bench = Bench(tmp_path)
    yield bench
    bench.db.close()


def test_every_file_goes_to_the_right_plugins(bench: Bench) -> None:
    case = bench.case("zip(a,zip(b))")
    seen: list[Progress] = []
    assert bench.scheduler(report=seen.append).run(case)
    assert sorted(bench.analyser.calls) == [
        ("identify", "a"),
        ("identify", "b"),
        ("identify", "zip(a,zip(b))"),
        ("identify", "zip(b)"),
        ("inspect", "a"),
        ("inspect", "b"),
        ("unpack", "zip(a,zip(b))"),
        ("unpack", "zip(b)"),
    ]
    assert len(bench.db.appearances(case.id)) == 4
    assert (seen[-1].done, seen[-1].left) == (8, 2)  # the two slow jobs are still to come


def test_slow_plugins_run_in_their_own_pass(bench: Bench) -> None:
    case = bench.case("a")
    scheduler = bench.scheduler()
    scheduler.run(case)
    assert ("deep", "a") not in bench.analyser.calls
    scheduler.run(case, slow=True)
    assert bench.analyser.calls.count(("deep", "a")) == 1
    assert bench.counts(case) == {"done": 3}


def test_a_plugin_on_request_runs_only_when_asked_and_alone(bench: Bench) -> None:
    case = bench.case("zip(a,b)")
    bench.scheduler().run(case)
    before = len(bench.analyser.calls)
    [a] = [file for file in bench.db.appearances(case.id) if file.name == "a"]
    artefact = bench.db.artefact(a.artefact)
    assert artefact is not None
    for _ in range(2):  # the second time, the answer is there already
        assert bench.scheduler().run_one(case, artefact, "ghidra")
    assert bench.analyser.calls[before:] == [("ghidra", "a"), ("identify", "code of a")]
    bench.scheduler().run(case, slow=True)
    # Neither the other file nor the code is taken apart, and the code gets no checks.
    assert sorted(bench.analyser.calls[before + 2 :]) == [("deep", "a"), ("deep", "b")]
    assert not bench.db.count_jobs(case.id, JobState.WAITING)


def test_a_request_that_was_stopped_can_be_made_again(bench: Bench) -> None:
    case = bench.case("a")
    bench.scheduler().run(case)
    artefact = bench.db.artefact(bench.db.appearances(case.id)[0].artefact)
    assert artefact is not None
    with pytest.raises(StoppedError):
        bench.scheduler(stopped=lambda: True).run_one(case, artefact, "ghidra")
    bench.scheduler().cancel(case)
    assert bench.scheduler().run_one(case, artefact, "ghidra")
    assert ("ghidra", "a") in bench.analyser.calls


def test_known_files_are_not_analysed_again(bench: Bench) -> None:
    bench.scheduler().run(bench.case("zip(a,b)"))
    before = len(bench.analyser.calls)
    again = bench.case("zip(zip(a,b),b)")
    bench.scheduler().run(again)
    assert bench.analyser.calls[before:] == [
        ("identify", "zip(zip(a,b),b)"),
        ("unpack", "zip(zip(a,b),b)"),
    ]
    # The files inside the known archive still appear in the new case: top, zip, a, and b twice.
    assert len(bench.db.appearances(again.id)) == 5


def test_changed_settings_run_again(bench: Bench) -> None:
    case = bench.case("zip(a)")
    bench.scheduler().run(case)
    before = len(bench.analyser.calls)
    bench.scheduler(options={"unpack": {"passwords": ["infected"]}}).run(case)
    assert bench.analyser.calls[before:] == [("unpack", "zip(a)")]


def test_new_plugin_runs_on_an_old_case(bench: Bench) -> None:
    case = bench.case("zip(a)")
    bench.scheduler(plugins=[IDENTIFY, UNPACK]).run(case)
    before = len(bench.analyser.calls)
    bench.scheduler().run(case)
    assert bench.analyser.calls[before:] == [("inspect", "a")]


def test_archive_containing_itself_ends(bench: Bench) -> None:
    case = bench.case("zip(zip(a),zip(a),zip(a))")
    bench.scheduler().run(case)
    assert bench.analyser.calls.count(("unpack", "zip(a)")) == 1


@pytest.mark.parametrize(
    ("limits", "reason", "analysed"),
    [
        (CaseLimits(depth=1), "more than 1 levels deep", 3),
        (CaseLimits(files=2), "more than 2 files in the case", 2),
        (CaseLimits(total_mb=0), "more than 0 MB in the case", 0),
    ],
)
def test_case_limits_hold_work_until_raised(
    bench: Bench, limits: CaseLimits, reason: str, analysed: int
) -> None:
    case = bench.case("zip(zip(b,c),a)")
    bench.scheduler(limits).run(case)
    held = bench.db.jobs(case.id, JobState.HELD)
    assert {job.reason for job in held} == {reason}
    names = [text for name, text in bench.analyser.calls if name == "identify"]
    assert len(names) == analysed

    bench.scheduler().run(case)
    assert bench.db.count_jobs(case.id, JobState.HELD) == 0
    assert len({text for _, text in bench.analyser.calls}) == 5


def test_time_limit_leaves_work_for_later(bench: Bench) -> None:
    case = bench.case("zip(a,b,c)")
    bench.analyser.before = lambda name, text: time.sleep(0.02)
    assert not bench.scheduler(CaseLimits(seconds=0.03)).run(case)
    assert bench.counts(case)["waiting"] > 0
    assert bench.scheduler().run(case)
    assert len(bench.analyser.calls) == len(set(bench.analyser.calls))


def test_failure_is_tried_twice_and_does_not_stop_the_rest(bench: Bench) -> None:
    case = bench.case("zip(a,b)")
    bench.analyser.outcomes[("inspect", "a")] = Outcome.FAILED
    assert bench.scheduler().run(case)
    assert bench.analyser.calls.count(("inspect", "a")) == 2
    assert bench.analyser.calls.count(("inspect", "b")) == 1


def test_timeout_is_not_tried_again(bench: Bench) -> None:
    case = bench.case("a")
    bench.analyser.outcomes[("inspect", "a")] = Outcome.TIMED_OUT
    bench.scheduler().run(case)
    assert bench.analyser.calls.count(("inspect", "a")) == 1


@pytest.mark.parametrize("outcome", [Outcome.FAILED, Outcome.TIMED_OUT])
def test_what_failed_runs_again_when_asked(bench: Bench, outcome: Outcome) -> None:
    case = bench.case("a")
    bench.analyser.outcomes["inspect", "a"] = outcome
    bench.scheduler().run(case, slow=True)
    bench.analyser.outcomes.clear()
    bench.analyser.calls.clear()
    bench.scheduler().run(case, slow=True)
    assert bench.analyser.calls == []
    bench.scheduler().run(case, slow=True, again=True)
    assert bench.analyser.calls == [("inspect", "a")]
    assert all(
        bench.db.run(job.run_id or 0).outcome is Outcome.OK for job in bench.db.jobs(case.id)
    )


def test_a_failed_request_is_not_repeated_unasked(bench: Bench) -> None:
    case = bench.case("a")
    bench.analyser.outcomes["ghidra", "a"] = Outcome.FAILED
    artefact = bench.db.artefact(bench.db.appearances(case.id)[0].artefact)
    assert artefact is not None
    bench.scheduler().run_one(case, artefact, "ghidra")
    bench.analyser.calls.clear()
    bench.scheduler().run(case, slow=True, again=True)
    assert "ghidra" not in {name for name, _ in bench.analyser.calls}


def test_unidentified_file_still_reaches_general_plugins(bench: Bench) -> None:
    case = bench.case("a")
    bench.analyser.outcomes[("identify", "a")] = Outcome.FAILED
    bench.scheduler(plugins=[IDENTIFY, INSPECT, plugin("rules", "*")]).run(case)
    assert bench.analyser.calls == [("identify", "a"), ("identify", "a"), ("rules", "a")]


def test_cancel_then_carry_on(bench: Bench) -> None:
    case = bench.case("zip(a,b)")
    scheduler = bench.scheduler(workers=1)

    def cancel(name: str, text: str) -> None:
        if name == "unpack":
            bench.analyser.before = lambda name, text: None
            other = Database(bench.db.path)
            Scheduler(other, cast(Analyser, bench.analyser), ALL).cancel(case)
            other.close()

    extra = plugin("rules", "*")
    bench.analyser.before = cancel
    scheduler = bench.scheduler(plugins=[IDENTIFY, UNPACK, extra, INSPECT], workers=1)
    scheduler.run(case)
    assert bench.counts(case)["cancelled"] == 1
    scheduler.run(case)
    assert "cancelled" not in bench.counts(case)


@pytest.mark.parametrize("error", [KeyboardInterrupt, WorkerError("Docker is gone")])
def test_interruption_loses_nothing(bench: Bench, error: BaseException) -> None:
    case = bench.case("zip(a,b)")

    def interrupt(name: str, text: str) -> None:
        if text == "b":
            raise error

    bench.analyser.before = interrupt
    for _ in range(6):  # more often than a job that keeps crashing would be allowed
        with pytest.raises((KeyboardInterrupt, WorkerError)):
            bench.scheduler(workers=1).run(case)
    bench.analyser.before = lambda name, text: None
    assert bench.scheduler().run(case)
    assert bench.analyser.calls.count(("unpack", "zip(a,b)")) == 1
    assert ("inspect", "b") in bench.analyser.calls


CRASH = """
import os, sys
from pathlib import Path
from tests.unit.test_schedule import Bench
bench = Bench(Path(sys.argv[1]))
def before(name, text):
    print(name, text, flush=True)
    if (name, text) == ("inspect", "b"):
        os._exit(9)
bench.analyser.before = before
[case] = bench.db.cases()
bench.scheduler(workers=1).run(case)
"""


def crash(folder: Path) -> list[str]:
    done = subprocess.run(
        [sys.executable, "-c", CRASH, str(folder)], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 9, done.stderr
    return done.stdout.splitlines()


@pytest.mark.sqlite
def test_crash_resumes_without_repeating_work(bench: Bench, tmp_path: Path) -> None:
    case = bench.case("zip(b,a)")
    first = crash(tmp_path)
    assert bench.counts(case)["running"] == 1
    assert bench.scheduler().run(case)
    second = [" ".join(call) for call in bench.analyser.calls]
    assert set(first) & set(second) == {"inspect b"}
    assert bench.counts(case) == {"done": 6, "waiting": 2}


@pytest.mark.sqlite
def test_job_that_keeps_crashing_deadduck_is_given_up(bench: Bench, tmp_path: Path) -> None:
    case = bench.case("zip(b,a)")
    for _ in range(4):
        crash(tmp_path)
    assert bench.scheduler().run(case)
    assert ("inspect", "b") not in bench.analyser.calls
    failed = [
        run
        for job in bench.db.jobs(case.id, JobState.DONE)
        if job.run_id and (run := bench.db.run(job.run_id)).outcome is Outcome.FAILED
    ]
    assert [run.message for run in failed] == [
        "DeadDuck stopped unexpectedly 4 times while running this"
    ]


def test_two_scans_of_one_case_are_refused(bench: Bench) -> None:
    case = bench.case("a")

    def second(name: str, text: str) -> None:
        with Database(bench.db.path) as other, pytest.raises(CaseBusyError):
            Scheduler(other, cast(Analyser, bench.analyser), ALL).run(case)

    bench.analyser.before = second
    assert bench.scheduler().run(case)

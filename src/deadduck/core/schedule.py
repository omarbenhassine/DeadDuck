"""Decides what to run on each file of a case, and keeps going until nothing is left.

The work list lives in the database, so a scan that is stopped or crashes carries on where it was.
Only this thread uses the database. Plugins run in helper threads that just wait for their workers.
"""

import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any

from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.database import Database
from deadduck.core.model import Artefact, Case, How, Job, JobState, Outcome, Run
from deadduck.core.plugin import Manifest

UNKNOWN = "unknown"
MAX_ATTEMPTS = 2  # for a failure that might be bad luck, such as a busy computer
LOOK = 0.3  # seconds between looks at whether the analyst wants to stop
MAX_STARTS = 4  # for a job that keeps taking DeadDuck itself down


@dataclass(frozen=True)
class CaseLimits:
    depth: int = 10  # levels of files inside files
    files: int = 5000
    total_mb: int = 2048
    seconds: float = 15 * 60


@dataclass(frozen=True)
class Progress:
    done: int
    left: int
    job: Job
    run: Run


class CaseBusyError(Exception):
    pass


class StoppedError(Exception):
    """The analyst stopped the work. What was finished is kept."""


class _Census:
    """The files of a case in the order they were found, and which are beyond its limits."""

    def __init__(self, db: Database, case_id: int, limits: CaseLimits) -> None:
        self._db = db
        self._case_id = case_id
        self._limits = limits
        self._bytes = 0
        self._last = 0
        self._depth: dict[str, int] = {}
        self._over: dict[str, str] = {}

    def update(self) -> list[Artefact]:
        """Take in what was added since the last call, and return the files that are new."""
        new: list[Artefact] = []
        for number, appearance in self._db.new_appearances(self._case_id, self._last):
            self._last = number
            if appearance.artefact in self._depth:
                continue
            artefact = self._db.artefact(appearance.artefact)
            assert artefact is not None  # noqa: S101 - the database guarantees it
            depth = 0 if appearance.parent is None else self._depth[appearance.parent] + 1
            self._depth[artefact.sha256] = depth
            self._bytes += artefact.size
            limits = self._limits
            if depth > limits.depth:
                self._over[artefact.sha256] = f"more than {limits.depth} levels deep"
            elif len(self._depth) > limits.files:
                self._over[artefact.sha256] = f"more than {limits.files} files in the case"
            elif self._bytes > limits.total_mb * 1024 * 1024:
                self._over[artefact.sha256] = f"more than {limits.total_mb} MB in the case"
            new.append(artefact)
        return new

    def over(self, sha256: str) -> str:
        """Why this file is beyond the limits, or an empty text."""
        return self._over.get(sha256, "")


class Scheduler:
    def __init__(
        self,
        db: Database,
        analyser: Analyser,
        plugins: Iterable[Manifest],
        limits: CaseLimits | None = None,
        *,
        workers: int = 2,
        options: Mapping[str, Mapping[str, Any]] | None = None,
        report: Callable[[Progress], None] | None = None,
        stopped: Callable[[], bool] | None = None,
    ) -> None:
        self._db = db
        self._analyser = analyser
        self._plugins = {plugin.name: plugin for plugin in plugins}
        self._limits = limits or CaseLimits()
        self._workers = workers
        self._options = options or {}
        self._report = report
        self._stopped = stopped or (lambda: False)

    def run(self, case: Case, *, slow: bool = False, again: bool = False) -> bool:
        """Run the case's quick plugins, or with ``slow`` the others too.

        With ``again``, what failed or ran out of time gets another chance.

        Returns False if the time limit left work undone. Call it again to carry on.
        Raises StoppedError soon after ``stopped`` says so.
        """
        with only_one(self._db, case.id):
            # Nobody else works on this case, so a "running" job is one that never finished.
            for state in (JobState.RUNNING, JobState.HELD, JobState.CANCELLED):
                self._db.move_jobs(case.id, state, JobState.WAITING)
            if again:
                usual = [plugin.name for plugin in self._plugins.values() if not plugin.on_request]
                self._db.retry_jobs(case.id, usual)
            self._db.drop_outdated_jobs(
                case.id,
                [(p.name, p.version, self._settings(p)) for p in self._plugins.values()],
            )
            names = [plugin.name for plugin in self._plugins.values() if slow or not plugin.slow]
            return self._work(case, names, plan=True)

    def run_one(self, case: Case, artefact: Artefact, name: str) -> bool:
        """Run a plugin that has to be asked for, and leave the rest of the case as it is."""
        plugin = self._plugins[name]
        job = Job(case.id, artefact.sha256, name, plugin.version, self._settings(plugin))
        with only_one(self._db, case.id):
            for state in (JobState.RUNNING, JobState.HELD, JobState.CANCELLED):
                self._db.move_jobs(case.id, state, JobState.WAITING)
            self._db.add_jobs([job])
            # What comes out still has to be identified.
            return self._work(case, [name, *filter(self._finds_type, self._plugins)], plan=False)

    def cancel(self, case: Case) -> None:
        """Give up what has not started. Work that is running finishes."""
        self._db.move_jobs(case.id, JobState.WAITING, JobState.CANCELLED)

    def _work(self, case: Case, names: list[str], *, plan: bool) -> bool:
        deadline = time.monotonic() + self._limits.seconds
        census = _Census(self._db, case.id, self._limits)
        known = census.update()
        if plan:
            self._plan_all(case, known)
        running: dict[Future[Analysis], Job] = {}
        pool = ThreadPoolExecutor(self._workers)

        def next_job() -> Job | None:
            if len(running) >= self._workers or time.monotonic() >= deadline:
                return None
            return self._db.next_job(case.id, names)

        try:
            while True:
                while job := next_job():
                    self._check_stopped()
                    if reason := census.over(job.artefact):
                        self._db.hold_job(job, reason)
                    elif (run_id := self._db.reuse_run(job)) is not None:
                        self._after(case, census, job, self._db.run(run_id))
                    elif job.attempts >= MAX_STARTS:
                        self._save(case, census, job, Analysis(self._gave_up(job)))
                    else:
                        self._db.start_job(job)
                        artefact = self._artefact(job.artefact)
                        running[pool.submit(self._analyse, job, artefact)] = job
                if not running:
                    return self._db.next_job(case.id, names) is None
                self._check_stopped()
                for future in wait(running, LOOK, FIRST_COMPLETED).done:
                    analysis = future.result()
                    self._save(case, census, running.pop(future), analysis)
        finally:
            # After an error or Ctrl-C, stop the workers. Their jobs go back on the list.
            if running:
                self._analyser.stop()
            pool.shutdown(cancel_futures=True)
            # If the disk is full this fails too. Then the next scan does it, and the first error
            # is the one to show.
            with suppress(Exception):
                for job in running.values():
                    self._db.requeue_job(job, attempts=job.attempts)

    def _check_stopped(self) -> None:
        if self._stopped():
            raise StoppedError

    def _analyse(self, job: Job, artefact: Artefact) -> Analysis:
        return self._analyser.run(
            self._plugins[job.plugin], artefact, self._options.get(job.plugin)
        )

    def _save(self, case: Case, census: _Census, job: Job, analysis: Analysis) -> None:
        run = analysis.run
        if run.outcome is Outcome.FAILED and job.attempts + 1 < MAX_ATTEMPTS:
            self._db.requeue_job(job, attempts=job.attempts + 1)
            return
        kind = analysis.type
        if self._identifies(self._plugins[job.plugin]) and kind is None:
            kind = UNKNOWN
        run_id = self._db.finish_job(job, run, kind, analysis.children)
        self._after(case, census, job, self._db.run(run_id))

    def _after(self, case: Case, census: _Census, job: Job, run: Run) -> None:
        """Plan what a finished job makes possible."""
        if self._identifies(self._plugins[job.plugin]):
            self._plan(case, [self._artefact(job.artefact)], identified=True)
        self._plan(case, census.update(), identified=False)
        if self._report:
            left = self._db.count_jobs(case.id, JobState.WAITING, JobState.RUNNING)
            self._report(Progress(self._db.count_jobs(case.id, JobState.DONE), left, job, run))

    def _plan_all(self, case: Case, artefacts: list[Artefact]) -> None:
        """Plan every file of the case, including for plugins that are new since the last scan."""
        self._plan(case, artefacts, identified=False)
        done = {
            job.artefact
            for job in self._db.jobs(case.id, JobState.DONE)
            if (plugin := self._plugins.get(job.plugin))
            and self._identifies(plugin)
            and job.settings == self._settings(plugin)
        }
        self._plan(case, [file for file in artefacts if file.sha256 in done], identified=True)

    def _plan(self, case: Case, artefacts: list[Artefact], *, identified: bool) -> None:
        """Add jobs for the plugins that find the type, or for those that need to know it."""
        if identified:
            # What was found in a program is not found again in its decompiled code.
            derived = self._db.files_only(case.id, How.DECOMPILED)
            artefacts = [file for file in artefacts if file.sha256 not in derived]
        self._db.add_jobs(
            Job(case.id, artefact.sha256, plugin.name, plugin.version, self._settings(plugin))
            for artefact in artefacts
            for plugin in self._plugins.values()
            if self._identifies(plugin) != identified
            and not plugin.on_request
            and plugin.accepts_type(artefact.type or UNKNOWN)
        )

    @staticmethod
    def _identifies(plugin: Manifest) -> bool:
        return "type" in plugin.produces

    def _finds_type(self, name: str) -> bool:
        return self._identifies(self._plugins[name])

    def _settings(self, plugin: Manifest) -> str:
        return self._analyser.settings(plugin, self._options.get(plugin.name))

    def _artefact(self, sha256: str) -> Artefact:
        artefact = self._db.artefact(sha256)
        assert artefact is not None  # noqa: S101 - the database guarantees it
        return artefact

    def _gave_up(self, job: Job) -> Run:
        return Run(
            artefact=job.artefact,
            plugin=job.plugin,
            plugin_version=job.plugin_version,
            settings=job.settings,
            outcome=Outcome.FAILED,
            seconds=0,
            message=f"DeadDuck stopped unexpectedly {job.attempts} times while running this",
        )


@contextmanager
def only_one(db: Database, case_id: int) -> Iterator[None]:
    """Hold a case's lock, which disappears with this process, however it ends."""
    with db.only_one(case_id) as mine:
        if not mine:
            raise CaseBusyError("another DeadDuck is already working on this case")
        yield

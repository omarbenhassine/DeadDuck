"""One analyst's DeadDuck folder: the case database, the encrypted samples and their key."""

import os
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from typing import Any, BinaryIO, Self

from deadduck.core.analyse import Analyser
from deadduck.core.code import DECOMPILERS, Code, all_code
from deadduck.core.database import Database
from deadduck.core.model import Artefact, Case, JobState, Run
from deadduck.core.overview import overview
from deadduck.core.plugin import Manifest, switched_on
from deadduck.core.postgres import address_in, connector, owner_of
from deadduck.core.schedule import UNKNOWN, CaseLimits, Progress, Scheduler, only_one
from deadduck.core.sigma_draft import SigmaDraft
from deadduck.core.sigma_draft import draft as draft_rules
from deadduck.core.store import Store, StoreError, load_key
from deadduck.core.verdict import Assessment, assess, latest_jobs
from deadduck.core.worker import DockerError, Runner, WorkerError
from deadduck.core.yara_draft import Drafter, YaraDraft

MB = 1024 * 1024
WORKERS = 2

UNLOCKING = ("archive", "office", "pdf")  # plugins that take passwords
LOCKED = "password-protected"  # what they say about a file that they cannot open
MAX_PASSWORDS = 50


class UnfitError(Exception):
    """A plugin cannot do anything with this file."""


def with_passwords(
    options: Mapping[str, Mapping[str, Any]], found: Sequence[str]
) -> dict[str, Mapping[str, Any]]:
    """The options, with more passwords for the plugins that open locked files."""
    made = dict(options)
    for name in UNLOCKING if found else ():
        given = made.get(name, {}).get("passwords", [])
        more = [word for word in found if word not in given]
        made[name] = {**made.get(name, {}), "passwords": [*given, *more]}
    return made


def default_home() -> Path:
    if chosen := os.environ.get("DEADDUCK_HOME"):
        return Path(chosen)
    data = os.environ.get("XDG_DATA_HOME")
    return (Path(data) if data else Path.home() / ".local" / "share") / "deadduck"


class Workspace:
    def __init__(self, home: Path, plugins: Sequence[Manifest] | None = None) -> None:
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.home = home
        samples = home / "samples"
        key = load_key(home / "key", samples)
        self.store = Store(samples, key)
        address = address_in(home)
        connect = connector(address, owner_of(key)) if address else None
        self.db = Database(home / "cases.db", connect=connect)
        self.plugins = switched_on() if plugins is None else list(plugins)
        self.analyser = Analyser(Runner(), self.store)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.db.close()

    def open_case(
        self, files: Sequence[tuple[str, BinaryIO]], title: str = "", max_mb: int | None = None
    ) -> Case:
        """Take files into a new case. Nothing is kept if one of them cannot be read."""
        left = (max_mb or CaseLimits().total_mb) * MB
        taken: list[tuple[str, Artefact]] = []
        try:
            for name, source in files:
                artefact = self.store.add(source, left)
                left -= artefact.size
                taken.append((name.encode(errors="replace").decode(), artefact))
            more = f" and {len(taken) - 1} more" if len(taken) > 1 else ""
            return self.db.create_case(title or taken[0][0] + more, taken)
        except BaseException:
            for _, artefact in taken:
                if self.db.artefact(artefact.sha256) is None:
                    with suppress(StoreError):
                        self.store.remove(artefact.sha256)
            raise

    def scan(
        self,
        case: Case,
        *,
        slow: bool,
        again: bool = False,
        limits: CaseLimits | None = None,
        options: Mapping[str, Mapping[str, Any]] | None = None,
        report: Callable[[Progress], None] | None = None,
        stopped: Callable[[], bool] | None = None,
    ) -> Assessment:
        """Run what is left to do in a case, then judge it and save the verdict if it changed.

        A file that is locked is tried again with the passwords found elsewhere in the case.
        With ``again``, checks that failed earlier are tried once more.
        """
        tried = None
        while (passwords := self._found_passwords(case)) != tried:
            tried = passwords
            scheduler = Scheduler(
                self.db,
                self.analyser,
                self.plugins,
                limits,
                workers=WORKERS,
                options=with_passwords(options or {}, passwords),
                report=report,
                stopped=stopped,
            )
            if not scheduler.run(case, slow=slow, again=again):
                break
            again = False
        assessment = assess(self.db, case.id, self.plugins)
        earlier = self.db.verdicts(case.id)
        new = assessment.verdict
        if not earlier or replace(earlier[-1], created=new.created) != new:
            self.db.save_verdict(case.id, new)
        return assessment

    def readable(self, case: Case, sha256: str) -> Artefact:
        """The file, if a decompiler can read it. Raises UnfitError if none can."""
        artefact = self.db.artefact(sha256)
        if artefact is None or case.id not in self.db.cases_with(sha256):
            raise UnfitError("this file is not in the case")
        kind = artefact.type or UNKNOWN
        if self.decompiler(artefact) is None:
            raise UnfitError(f"only programs can be taken apart, and this is {kind}")
        return artefact

    def decompiler(self, artefact: Artefact) -> str | None:
        """The plugin that can turn this file back into code."""
        kind = artefact.type or UNKNOWN
        fitting = (p.name for p in self.plugins if p.name in DECOMPILERS and p.accepts_type(kind))
        return next(fitting, None)

    def decompile(
        self,
        case: Case,
        sha256: str,
        *,
        report: Callable[[Progress], None] | None = None,
        stopped: Callable[[], bool] | None = None,
    ) -> Code | None:
        """Turn one program back into code. Returns None if that did not get its turn."""
        artefact = self.readable(case, sha256)
        scheduler = Scheduler(
            self.db, self.analyser, self.plugins, report=report, stopped=stopped, workers=WORKERS
        )
        scheduler.run_one(case, artefact, self.decompiler(artefact) or "")
        return all_code(self.db, case.id).get(sha256)

    def draft_yara(
        self,
        artefact: Artefact,
        harmless: Sequence[Path] = (),
        report: Callable[[str], None] | None = None,
    ) -> YaraDraft:
        """A YARA rule for this file, tried on harmless files. Raises DraftError if none fits."""
        image = self.analyser.image_id("yara", self.plugins)
        return Drafter(self.analyser.runner, self.store, image, report).draft(artefact, harmless)

    def draft_sigma(self, case: Case, harmless: Sequence[Case] = ()) -> SigmaDraft:
        """Sigma rules for what was seen in this case, tried on what harmless programs did."""
        ordinary = [run for other in harmless for run in self._runs(other)]
        return draft_rules(self._runs(case), ordinary, f"DeadDuck case {case.id}")

    def _runs(self, case: Case) -> list[Run]:
        jobs = latest_jobs(self.db, case.id)
        return [self.db.run(job.run_id) for job in jobs if job.run_id is not None]

    def missing_tool(self) -> str:
        """Why DeadDuck cannot analyse anything yet, or an empty text."""
        for plugin in self.plugins:
            try:
                self.analyser.settings(plugin)
            except DockerError as error:
                return str(error)
            except WorkerError as error:
                return f"the {plugin.name} plugin is not ready ({error}). Run: deadduck doctor"
        return ""

    def _found_passwords(self, case: Case) -> list[str]:
        """Passwords that a message in the case mentions, if the case has a locked file."""
        jobs = self.db.jobs(case.id, JobState.DONE)
        runs = [self.db.run(job.run_id) for job in jobs if job.run_id is not None]
        if not any(run.plugin in UNLOCKING and LOCKED in run.message for run in runs):
            return []
        found: set[str] = set()
        for run in runs:
            listed = run.facts.get("passwords")
            if isinstance(listed, list):
                found |= {word for word in listed if isinstance(word, str) and len(word) <= 100}
        return sorted(found)[:MAX_PASSWORDS]

    def overview(self, case: Case) -> dict[str, Any]:
        return overview(self.db, case, self.plugins)

    def copies(self) -> list[Path]:
        """The case database as it was at an update, or before going back from one."""
        return sorted(self.home.glob("cases.db.v*.bak"))

    def purge(self, case: Case) -> int:
        """Delete a case for good, with the samples no other case has. Returns how many."""
        with only_one(self.db, case.id):
            going = self.db.only_in(case.id)
            # Copies from an update still hold the case. They go before the case itself, so that
            # going back to an earlier version can never bring it back.
            for copy in self.copies():
                copy.unlink(missing_ok=True)
            # Samples first: if this is interrupted, the case is still there to purge again.
            for sha256 in going:
                with suppress(StoreError):
                    self.store.remove(sha256)
            self.db.delete_case(case.id)
        (self.home / f"case-{case.id}.lock").unlink(missing_ok=True)
        return len(going)

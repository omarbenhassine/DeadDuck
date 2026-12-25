"""One analyst's DeadDuck folder: the case database, the encrypted samples and their key."""

import os
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from typing import Any, BinaryIO, Self

from deadduck.core.analyse import Analyser
from deadduck.core.database import Database
from deadduck.core.model import Appearance, Artefact, Case
from deadduck.core.overview import overview
from deadduck.core.plugin import Manifest, built_in
from deadduck.core.schedule import CaseLimits, Progress, Scheduler, only_one
from deadduck.core.store import Store, StoreError, load_key
from deadduck.core.verdict import Assessment, assess
from deadduck.core.worker import Runner

MB = 1024 * 1024
WORKERS = 2


def default_home() -> Path:
    if chosen := os.environ.get("DEADDUCK_HOME"):
        return Path(chosen)
    data = os.environ.get("XDG_DATA_HOME")
    return (Path(data) if data else Path.home() / ".local" / "share") / "deadduck"


class Workspace:
    def __init__(self, home: Path, plugins: Sequence[Manifest] | None = None) -> None:
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.home = home
        self.store = Store(home / "samples", load_key(home / "key"))
        self.db = Database(home / "cases.db")
        self.plugins = [m for m, _ in built_in()] if plugins is None else list(plugins)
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
        except BaseException:
            for _, artefact in taken:
                if self.db.artefact(artefact.sha256) is None:
                    with suppress(StoreError):
                        self.store.remove(artefact.sha256)
            raise
        more = f" and {len(taken) - 1} more" if len(taken) > 1 else ""
        case = self.db.create_case(title or taken[0][0] + more)
        for name, artefact in taken:
            self.db.add_artefact(case.id, artefact, Appearance(artefact.sha256, name))
        return case

    def scan(
        self,
        case: Case,
        *,
        slow: bool,
        limits: CaseLimits | None = None,
        options: Mapping[str, Mapping[str, Any]] | None = None,
        report: Callable[[Progress], None] | None = None,
    ) -> Assessment:
        """Run what is left to do in a case, then judge it and save the verdict if it changed."""
        scheduler = Scheduler(
            self.db,
            self.analyser,
            self.plugins,
            limits,
            workers=WORKERS,
            options=options,
            report=report,
        )
        scheduler.run(case, slow=slow)
        assessment = assess(self.db, case.id, self.plugins)
        earlier = self.db.verdicts(case.id)
        new = assessment.verdict
        if not earlier or replace(earlier[-1], created=new.created) != new:
            self.db.save_verdict(case.id, new)
        return assessment

    def overview(self, case: Case) -> dict[str, Any]:
        return overview(self.db, case, self.plugins)

    def purge(self, case: Case) -> int:
        """Delete a case for good, with the samples no other case has. Returns how many."""
        with only_one(self.db, case.id):
            going = self.db.only_in(case.id)
            # Samples first: if this is interrupted, the case is still there to purge again.
            for sha256 in going:
                with suppress(StoreError):
                    self.store.remove(sha256)
            self.db.delete_case(case.id)
            # Copies made before a layout upgrade would still hold the case.
            for backup in self.home.glob("cases.db.v*.bak"):
                backup.unlink()
        (self.home / f"case-{case.id}.lock").unlink(missing_ok=True)
        return len(going)

"""Finds the functions of a program, or the classes of an app, in the code made of it."""

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field

from deadduck.core.database import Database
from deadduck.core.model import EvidenceKind, How, Run
from deadduck.core.verdict import latest_jobs

# The plugins that turn programs back into code, and the name of the file that each one makes.
DECOMPILERS = {"ghidra": "decompiled.c", "jadx": "decompiled.java"}


@dataclass(frozen=True, order=True)
class Function:
    """A function of a program. For an Android app, a whole class."""

    address: int  # or the number of the class
    size: int  # in the program, or how many lines the class has
    start: int  # in the file with the code
    length: int
    name: str
    findings: list[int] = field(default_factory=list, compare=False)


@dataclass(frozen=True)
class Code:
    """What came of taking one program apart."""

    run: Run
    file: str  # the file with the code, or an empty text
    functions: list[Function]  # by address

    @property
    def found(self) -> int:
        """How many functions there are. ``functions`` can leave small ones out."""
        count = self.run.facts.get("found")
        return count if type(count) is int else len(self.functions)

    @property
    def part(self) -> str:
        """What the code is divided into."""
        return "class" if self.run.plugin == "jadx" else "function"

    def at(self, address: int, base: int | None) -> Function | None:
        """The function that holds an address. ``base`` is where another tool had the program."""
        own = self.run.facts.get("base")
        if base is not None and isinstance(own, int):
            address += own - base
        place = bisect_right(self.functions, address, key=lambda item: item.address)
        found = self.functions[place - 1] if place else None
        return found if found and address < found.address + max(found.size, 1) else None


def all_code(db: Database, case_id: int) -> dict[str, Code]:
    """The programs of a case that were taken apart, with the findings about their functions."""
    runs = [db.run(job.run_id) for job in latest_jobs(db, case_id) if job.run_id is not None]
    apart = [run for run in runs if run.plugin in DECOMPILERS]
    if not apart:
        return {}
    # An app's manifest is made readable as well, but it is no code.
    made = {
        (place.parent, place.name): place.artefact
        for place in db.appearances(case_id)
        if place.how is How.DECOMPILED
    }
    code = {
        run.artefact: Code(
            run,
            made.get((run.artefact, DECOMPILERS[run.plugin]), ""),
            _functions(run.facts.get("functions")),
        )
        for run in apart
    }
    for run in runs:
        if run.artefact in code:
            _note(code[run.artefact], run)
    return code


def _functions(listed: object) -> list[Function]:
    """What the plugin listed, without rows that make no sense: it has read a hostile file."""
    rows = listed if isinstance(listed, list) else []
    return sorted(Function(*row) for row in rows if _is_function(row))


def _is_function(row: object) -> bool:
    if not isinstance(row, list) or len(row) != 5 or not isinstance(row[4], str):
        return False
    return all(type(value) is int and value >= 0 for value in row[:4])


def _note(code: Code, run: Run) -> None:
    for finding in run.findings:
        starts = (e.start for e in finding.evidence if e.kind is EvidenceKind.FUNCTION)
        for function in _held(code, starts, run.facts.get("base")):
            if finding.id is not None and finding.id not in function.findings:
                function.findings.append(finding.id)


def _held(code: Code, addresses: Iterable[int], base: object) -> Iterable[Function]:
    for address in addresses:
        if function := code.at(address, base if isinstance(base, int) else None):
            yield function

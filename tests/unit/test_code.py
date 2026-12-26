"""Findings and the functions they are about."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from deadduck.core.code import Code, Function, all_code
from deadduck.core.database import Database
from deadduck.core.model import (
    Appearance,
    Artefact,
    Child,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Job,
    Outcome,
    Run,
    Severity,
)

PROGRAM, CODE = "a" * 64, "b" * 64


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    with Database(tmp_path / "cases.db") as db:
        case = db.create_case("a")
        db.add_artefact(case.id, Artefact(PROGRAM, 9, "linux/elf"), Appearance(PROGRAM, "a"))
        yield db


def test_the_code_of_an_app_is_not_its_manifest(db: Database) -> None:
    job = Job(1, PROGRAM, "jadx", "1.0.0", "")
    db.add_jobs([job])
    run = Run(PROGRAM, "jadx", "1.0.0", "", Outcome.OK, 1, facts={"functions": [[1, 9, 0, 5, "a"]]})
    made = [
        Child(Artefact(CODE, 99, None), "decompiled.java", How.DECOMPILED),
        Child(Artefact("c" * 64, 99, None), "AndroidManifest.txt", How.DECOMPILED),
    ]
    db.finish_job(db.jobs(1)[0], run, None, made)
    code = all_code(db, 1)[PROGRAM]
    assert (code.file, code.part, code.functions) == (CODE, "class", [Function(1, 9, 0, 5, "a")])


def finish(db: Database, plugin: str, *findings: Finding, **facts: object) -> None:
    job = Job(1, PROGRAM, plugin, "1.0.0", "")
    db.add_jobs([job])
    [job] = [job for job in db.jobs(1) if job.plugin == plugin]
    run = Run(PROGRAM, plugin, "1.0.0", "", Outcome.OK, 1, findings=findings, facts=dict(facts))
    child = Child(Artefact(CODE, 99, None), "decompiled.c", How.DECOMPILED)
    db.finish_job(job, run, None, [child] if plugin == "ghidra" else [])


def about(*addresses: int) -> Finding:
    places = tuple(Evidence(PROGRAM, EvidenceKind.FUNCTION, address) for address in addresses)
    return Finding("Writes a file", Severity.INFO, Confidence.MEDIUM, places)


def test_findings_point_into_the_code_even_if_the_program_was_loaded_elsewhere(
    db: Database,
) -> None:
    listed = [[0x101000, 16, 0, 50, "first"], [0x101100, 16, 50, 49, "second"]]
    finish(db, "capa", about(0x2001004), about(0x2001100, 0x2001010), base=0x2000000)
    finish(db, "floss", about(0x101001))  # does not say where it had the program
    assert all_code(db, 1) == {}
    finish(db, "ghidra", functions=listed, base=0x100000, found=3)
    code = all_code(db, 1)[PROGRAM]
    assert (code.file, code.found) == (CODE, 3)
    assert [(f.name, f.findings) for f in code.functions] == [("first", [1, 3]), ("second", [2])]


def test_addresses_outside_every_function() -> None:
    run = Run(PROGRAM, "ghidra", "1.0.0", "", Outcome.OK, 1)
    code = Code(run, CODE, [Function(10, 5, 0, 9, "a"), Function(20, 5, 9, 9, "b")])
    found = {address: code.at(address, None) for address in (9, 10, 14, 15, 24, 25)}
    assert [address for address, function in found.items() if function] == [10, 14, 24]


def test_rows_that_make_no_sense_are_left_out(db: Database) -> None:
    good = [1, 1, 0, 1, "ok"]
    odd = [None, [], [1, 1, 0, 1], [1, 1, 0, 1, 5], [1, 1, -1, 1, "a"], [True, 1, 0, 1, "a"]]
    finish(db, "ghidra", functions=[*odd, good], found="many", base="here")
    code = all_code(db, 1)[PROGRAM]
    assert ([f.name for f in code.functions], code.found) == (["ok"], 1)

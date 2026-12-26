import sqlite3
import stat
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from deadduck.core.connection import load_migrations
from deadduck.core.database import Database, DatabaseError
from deadduck.core.model import (
    Appearance,
    Artefact,
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Origin,
    Outcome,
    Result,
    Run,
    Severity,
    Verdict,
)

A, B = "a" * 64, "b" * 64


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "cases.db"


@pytest.fixture
def db(path: Path) -> Iterator[Database]:
    with Database(path) as database:
        yield database


def example_run() -> Run:
    return Run(
        artefact=A,
        plugin="example",
        plugin_version="1.2.0",
        settings='{"rules":"2026.12"}',
        outcome=Outcome.INCOMPLETE,
        seconds=1.5,
        message="packed",
        findings=(
            Finding(
                "Starts PowerShell",
                Severity.HIGH,
                Confidence.MEDIUM,
                (
                    Evidence(A, EvidenceKind.OFFSET, 10, 4),
                    Evidence(A, EvidenceKind.FUNCTION, 0x401000),
                ),
                Origin.RULE,
                ("T1059.001",),
            ),
            Finding(
                "Signed",
                Severity.INFO,
                Confidence.MEDIUM,
                (Evidence(A, EvidenceKind.OFFSET, 0, 4),),
                reassuring=True,
            ),
        ),
        indicators=(Indicator("domain", "example.com", "found in a string"),),
        facts={"sections": [{"name": ".text\x00", "entropy": 7.5}]},
        events=(
            Event(0, EventKind.PROCESS, "start", "a.exe", 0, 1, detail={"image": "C:\\a.exe"}),
            Event(3, EventKind.FILE, "write", "C:\\b\u202e.txt", process=1),
        ),
    )


def test_everything_survives_reopening(path: Path) -> None:
    with Database(path) as db:
        case = db.create_case("invoice.zip")
        db.add_artefact(case.id, Artefact(A, 100), Appearance(A, "invoice.zip"))
        child = Appearance(B, "run\u202egpj.exe", A, How.EXTRACTED)
        db.add_artefact(case.id, Artefact(B, 50, "windows/exe"), child)
        run = db.save_run(example_run())
        finding = run.findings[0]
        assert finding.id is not None
        verdict = Verdict(
            Result.SUSPICIOUS, Confidence.LOW, "1", (finding.id,), (), ("1 file: no password",)
        )
        db.save_verdict(case.id, verdict)

    with Database(path) as db:
        assert db.cases() == [case]
        assert db.case(case.id) == case
        assert db.artefact(B) == Artefact(B, 50, "windows/exe")
        assert db.appearances(case.id) == [Appearance(A, "invoice.zip"), child]
        assert db.runs(A) == [run]
        assert db.finding(finding.id) == finding
        assert db.verdicts(case.id) == [verdict]


def test_same_file_in_two_cases_is_stored_once(db: Database) -> None:
    for title in ("one", "two"):
        case = db.create_case(title)
        assert db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "x"))
        assert not db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "x"))
        assert len(db.appearances(case.id)) == 1


def test_known_type_is_not_forgotten(db: Database) -> None:
    case = db.create_case("one")
    db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "x"))
    db.set_type(A, "archive/zip")
    db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "again"))
    assert db.artefact(A) == Artefact(A, 1, "archive/zip")


def test_failed_save_leaves_nothing_behind(db: Database) -> None:
    case = db.create_case("one")
    db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "x"))
    unknown = Evidence(B, EvidenceKind.OFFSET, 0, 1)  # B was never added
    finding = Finding("Looks bad", Severity.LOW, Confidence.LOW, (unknown,))
    with pytest.raises((sqlite3.IntegrityError, DatabaseError)):
        db.save_run(Run(A, "example", "1", "{}", Outcome.OK, 1.0, findings=(finding,)))
    assert db.runs(A) == []


def test_missing_records(db: Database) -> None:
    assert db.case(99) is None
    assert db.artefact(A) is None
    assert db.finding(99) is None


@pytest.mark.sqlite
def test_only_the_owner_can_read_the_file(path: Path, db: Database) -> None:
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.sqlite
def test_upgrade_keeps_data_and_a_backup(path: Path) -> None:
    current = load_migrations()
    with Database(path) as db:
        case = db.create_case("before the upgrade")
    newer = [*current, "ALTER TABLE cases ADD COLUMN note TEXT;"]
    with Database(path, newer) as db:
        assert db.version == len(newer)
        assert db.cases() == [case]
    with Database(path.with_name(f"cases.db.v{len(current)}.bak")) as backup:
        assert backup.cases() == [case]


@pytest.mark.sqlite
def test_failed_upgrade_changes_nothing(path: Path) -> None:
    current = load_migrations()
    with Database(path) as db:
        case = db.create_case("safe")
    broken = [*current, "ALTER TABLE cases ADD COLUMN note TEXT; SELECT * FROM missing;"]
    with pytest.raises(DatabaseError, match="failed"):
        Database(path, broken)
    with Database(path) as db:
        assert db.version == len(current)
        assert db.cases() == [case]


@pytest.mark.sqlite
def test_newer_database_is_refused(path: Path) -> None:
    with Database(path, [*load_migrations(), "SELECT 1;"]):
        pass
    with pytest.raises(DatabaseError, match="newer DeadDuck"):
        Database(path)


def test_two_can_create_it_at_once(path: Path) -> None:
    def create() -> int:
        with Database(path) as db:
            return db.version

    with ThreadPoolExecutor(8) as pool:
        found = [future.result() for future in [pool.submit(create) for _ in range(8)]]
    assert len(set(found)) == 1

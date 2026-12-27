"""Comparing cases, and searching all of them."""

import hashlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from deadduck.core.compare import Relation, Strength, describe, related
from deadduck.core.connection import load_migrations
from deadduck.core.database import Database
from deadduck.core.model import (
    Appearance,
    Artefact,
    Case,
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    Indicator,
    Outcome,
    Run,
    Severity,
)

from .test_tlsh import CHANGED, LONG, SHORT


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    with Database(tmp_path / "cases.db") as database:
        yield database


def add(
    db: Database,
    name: str,
    *,
    case: Case | None = None,
    content: str = "",
    size: int = 5000,
    indicators: tuple[tuple[str, str], ...] = (),
    acts: tuple[tuple[str, str], ...] = (),
    **facts: dict[str, Any],
) -> Case:
    """A file in a case, with one run for each plugin in ``facts``."""
    case = case or db.create_case(f"case of {name}")
    sha256 = hashlib.sha256((content or name).encode()).hexdigest()
    db.add_artefact(case.id, Artefact(sha256, size, "windows/exe"), Appearance(sha256, name))
    runs = facts or {"identify": {}}
    for plugin, noted in runs.items():
        finding = Finding(
            f"{name} starts 100% of PowerShell",
            Severity.LOW,
            Confidence.LOW,
            (Evidence(sha256, EvidenceKind.OFFSET, 0, 1),),
            attack=("T1059.001",),
        )
        db.save_run(
            Run(
                sha256,
                plugin.replace("_", "-"),
                "1.0.0",
                "{}",
                Outcome.OK,
                1.0,
                findings=(finding,),
                indicators=tuple(Indicator(kind, value, "") for kind, value in indicators),
                events=tuple(
                    Event(number, EventKind.SYSTEM, action, target)
                    for number, (action, target) in enumerate(acts)
                ),
                facts=noted,
            )
        )
    return case


def links(relation: Relation) -> list[tuple[str, str]]:
    return [(link.kind, link.strength.value) for link in relation.links]


def test_nothing_in_common(db: Database) -> None:
    add(db, "a.exe", indicators=(("domain", "a.example"),))
    case = add(db, "b.exe", indicators=(("domain", "b.example"),))
    assert related(db, case) == []


def test_the_same_file_is_the_strongest_link(db: Database) -> None:
    near = add(db, "x.exe", indicators=(("domain", "bad.example"),))
    same = add(db, "old.exe", content="same", indicators=(("ip", "192.0.2.7"),))
    case = add(db, "new.exe", content="same", indicators=(("ip", "192.0.2.7"),))
    add(db, "y.exe", case=case, indicators=(("domain", "bad.example"),))
    found = related(db, case)
    assert [relation.case for relation in found] == [same.id, near.id]
    # The address inside that same file is not listed a second time.
    assert links(found[0]) == [("same-file", "strong")]
    assert links(found[1]) == [("domain", "moderate")]
    assert found[1].strength is Strength.MODERATE


def test_two_moderate_links_are_strong(db: Database) -> None:
    shared = (("domain", "bad.example"), ("url", "http://bad.example/a"))
    add(db, "a.exe", indicators=shared)
    [relation] = related(db, add(db, "b.exe", indicators=shared))
    assert relation.strength is Strength.STRONG


def test_paths_and_settings_are_no_link(db: Database) -> None:
    shared = (("path", "C:\\Windows\\System32\\cmd.exe"), ("registry", "Software\\Run"))
    add(db, "a.exe", indicators=shared)
    assert related(db, add(db, "b.exe", indicators=shared)) == []


def test_names_that_samples_made_up_when_they_ran(db: Database) -> None:
    ordinary = (
        ("create-mutex", "Local\\SM0:304:120:WilError_03"),
        ("create-mutex", "\\Sessions\\1\\BaseNamedObjects\\Local\\ZonesCacheCounterMutex"),
        ("create-mutex", "Global\\a1"),
        ("start-service", "SomeService"),
    )
    add(db, "a.json", acts=ordinary)
    assert related(db, add(db, "b.json", acts=ordinary)) == []
    own = (("create-mutex", "Global\\kX9-friday"), ("create-service", "WinUpdHelper"))
    add(db, "c.json", acts=own)
    [relation] = related(db, add(db, "d.json", acts=own))
    assert links(relation) == [("mutex", "moderate"), ("service", "moderate")]
    assert relation.strength is Strength.MODERATE


def test_nearly_the_same_file(db: Database) -> None:
    other = add(db, "old.exe", identify={"tlsh": LONG[1]})
    add(db, "far.exe", identify={"tlsh": SHORT[1]})
    add(db, "odd.exe", identify={"tlsh": "T1 not a fingerprint"})
    add(db, "tiny.exe", identify={"tlsh": LONG[1]}, size=300)
    [relation] = related(db, add(db, "new.exe", identify={"tlsh": CHANGED[1]}))
    [link] = relation.links
    assert (relation.case, link.kind, link.value, link.strength) == (
        other.id,
        "similar-file",
        "5",
        Strength.STRONG,
    )


def test_programs_built_alike(db: Database) -> None:
    signature = {"present": True, "signers": [{"subject": "CN=Example"}, "odd"]}
    facts = {
        "import_hash": "abc",
        "debug_path": "D:\\me\\stealer.pdb",
        "dotnet": False,
        "signature": signature,
    }
    add(db, "a.exe", windows_program=facts, dotnet={"module_id": "11-22"})
    [relation] = related(db, add(db, "b.exe", windows_program=facts, dotnet={"module_id": "11-22"}))
    assert links(relation) == [
        ("debug-path", "strong"),
        ("module-id", "strong"),
        ("import-hash", "moderate"),
        ("signer", "weak"),
    ]


def test_import_hash_of_dotnet_says_nothing(db: Database) -> None:
    facts = {"import_hash": "f34d5f2d4577ed6d9ceec516c1f5a744", "dotnet": True}
    add(db, "a.exe", windows_program=facts)
    assert related(db, add(db, "b.exe", windows_program=facts)) == []


def test_programs_that_can_do_the_same(db: Database) -> None:
    able = [{"name": f"do thing {number}"} for number in range(12)]
    add(db, "a.exe", capa={"capabilities": able})
    add(db, "few.exe", capa={"capabilities": able[:5]})
    [relation] = related(db, add(db, "b.exe", capa={"capabilities": able[:10]}))
    assert [(link.kind, link.value) for link in relation.links] == [("capability", "10 of 12")]


def test_what_is_everywhere_connects_nothing(db: Database) -> None:
    for number in range(8):
        add(db, f"{number}.exe", indicators=(("domain", "common.example"),))
    case = add(db, "new.exe", indicators=(("domain", "common.example"),))
    assert related(db, case) == []


def test_odd_facts_are_survived(db: Database) -> None:
    odd = {"import_hash": None, "signature": "no", "capabilities": {"a": 1}, "tlsh": 5}
    add(db, "a.exe", identify=odd, windows_program=odd, capa=odd, dotnet=odd)
    assert related(db, add(db, "b.exe", identify=odd, windows_program=odd, capa=odd)) == []


def test_description_is_plain_data(db: Database) -> None:
    other = add(db, "a.exe", content="same")
    case = add(db, "b.exe", content="same")
    [told] = describe(db, related(db, case))
    assert (told["case"], told["title"], told["to_check"], told["strength"]) == (
        other.id,
        "case of a.exe",
        None,
        "strong",
    )
    assert told["links"][0]["kind"] == "same-file"


def test_deleted_case_is_forgotten(db: Database) -> None:
    other = add(db, "a.exe", identify={"tlsh": LONG[1]})
    case = add(db, "b.exe", identify={"tlsh": LONG[1]})
    assert related(db, case)
    db.delete_case(other.id)
    assert related(db, case) == []


@pytest.mark.parametrize(
    ("text", "kinds"),
    [
        ("invoice", {"title", "name", "finding"}),
        ("BAD.example", {"domain"}),
        ("100%", {"finding"}),
        ("100_", set()),
        ("T1059", {"attack"}),
        ("built\\by", {"debug-path"}),
        ("nothing", set()),
    ],
)
def test_search(db: Database, text: str, kinds: set[str]) -> None:
    add(
        db,
        "Invoice.exe",
        indicators=(("domain", "www.bad.example"),),
        windows_program={"debug_path": "C:\\built\\by\\me.pdb"},
    )
    assert {row[0] for row in db.search(text, 50)} == kinds


def test_search_by_hash(db: Database) -> None:
    case = add(db, "a.exe")
    sha256 = db.appearances(case.id)[0].artefact
    assert db.search(sha256[:12].upper(), 5) == [("sha256", sha256, sha256, case.id)]
    assert db.search(sha256[1:12], 5) == []


@pytest.mark.sqlite
def test_upgrade_reads_what_was_noted_before(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    with Database(path, load_migrations()[:4]) as old:
        case = old.create_case("old")
        sha256 = "a" * 64
        old.add_artefact(case.id, Artefact(sha256, 5000), Appearance(sha256, "old.exe"))
        old._db.execute(
            "INSERT INTO runs (artefact, plugin, plugin_version, settings, outcome, message,"
            " started, seconds, facts) VALUES (?, 'windows-program', '1', '{}', 'ok', '',"
            " '2026-01-01T00:00:00+00:00', 1, ?)",
            (
                sha256,
                '{"import_hash": "abc", "dotnet": false, "debug_path": "a.pdb",'
                ' "signature": {"signers": [{"subject": "CN=Me"}]}}',
            ),
        )
        old._db.execute(
            "INSERT INTO runs (artefact, plugin, plugin_version, settings, outcome, message,"
            " started, seconds, facts) VALUES (?, 'capa', '1', '{}', 'ok', '',"
            " '2026-01-01T00:00:00+00:00', 1, ?)",
            (sha256, '{"capabilities": [{"name": "log keys"}, {"name": "log keys"}]}'),
        )
    with Database(path) as db:
        rows = db._db.execute("SELECT kind, value FROM traits ORDER BY kind").fetchall()
    assert [tuple(row) for row in rows] == [
        ("capability", "log keys"),
        ("debug-path", "a.pdb"),
        ("import-hash", "abc"),
        ("signer", "CN=Me"),
    ]

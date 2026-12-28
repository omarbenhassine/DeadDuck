"""What is different with PostgreSQL. With --postgres, all other unit tests use it as well."""

import hashlib
import io
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from deadduck.cli import main as cli
from deadduck.core.connection import DatabaseError, connect_sqlite, load_migrations
from deadduck.core.database import Database
from deadduck.core.gate import Action, Gate
from deadduck.core.model import (
    Access,
    Appearance,
    Artefact,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Outcome,
    Role,
    Run,
    Severity,
)
from deadduck.core.postgres import SETTINGS, _ready, address_in, connector, move
from deadduck.core.workspace import Workspace

A = "a" * 64


def layouts(folder: str) -> list[tuple[str, str, bool]]:
    """Table, column and whether it may be empty, from the scripts of SQLite."""
    db = sqlite3.connect(":memory:")
    for script in load_migrations(folder):
        db.executescript(script)
    tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    found = [
        (table, row[1], not (row[3] or row[5]))
        for table in tables
        if not table.startswith("sqlite_")
        for row in db.execute(f"PRAGMA table_info({table})")
    ]
    db.close()
    return sorted(found)


@pytest.fixture
def address(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    """An empty place in the database server for this test alone."""
    import psycopg

    given = request.config.getoption("--postgres")
    schema = "p" + hashlib.sha256(str(tmp_path).encode()).hexdigest()[:20]
    with psycopg.connect(given, autocommit=True) as db:
        db.execute(f"CREATE SCHEMA {schema}")
    yield psycopg.conninfo.make_conninfo(given, options=f"-csearch_path={schema}")


def open_(address: str, owner: str = "me") -> Database:
    return Database(Path("unused"), connect=connector(address, owner))


@pytest.mark.postgres
def test_both_have_the_same_layout(address: str) -> None:
    with open_(address) as db:
        rows = db._db.execute(
            "SELECT table_name, column_name, is_nullable = 'YES' FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name <> 'layout'"
        )
        assert sorted((row[0], row[1], row[2]) for row in rows) == layouts("migrations")


@pytest.mark.postgres
def test_a_database_belongs_to_one_folder(address: str) -> None:
    open_(address).close()
    with pytest.raises(DatabaseError, match="another DeadDuck folder"):
        open_(address, "somebody else")
    open_(address).close()


@pytest.mark.postgres
def test_a_newer_layout_is_refused(address: str) -> None:
    with open_(address) as db:
        db._db.execute("UPDATE layout SET version = 99")
    with pytest.raises(DatabaseError, match="newer DeadDuck"):
        open_(address)


@pytest.mark.postgres
def test_a_failed_upgrade_changes_nothing(address: str) -> None:
    from deadduck.core.postgres import Postgres

    scripts = load_migrations("migrations_postgres")
    with open_(address) as db:
        db.create_case("safe")
    with pytest.raises(DatabaseError, match="Upgrade to layout 2 failed"):
        Postgres(address, "me", [*scripts, "CREATE TABLE extra (id INT); SELECT * FROM missing"])
    with open_(address) as db:
        assert [case.title for case in db.cases()] == ["safe"]
        assert db.version == len(scripts)
        assert db._db.execute("SELECT to_regclass('extra')").fetchone()[0] is None


@pytest.mark.postgres
def test_long_and_strange_texts(address: str) -> None:
    long = "\u6f22" * 100_000 + "\0"
    with open_(address) as db:
        case = db.create_case(long)
        assert db.add_artefact(case.id, Artefact(A, 2**40), Appearance(A, long))
        assert not db.add_artefact(case.id, Artefact(A, 2**40), Appearance(A, long))
        found = Finding(
            long, Severity.LOW, Confidence.LOW, (Evidence(A, EvidenceKind.OFFSET, 0, 1),)
        )
        run = db.save_run(Run(A, "x", "1", long, Outcome.OK, 0.5, findings=(found,)))
        assert run.findings[0].claim == long.replace("\0", "\u2400")
        assert db.search("\u6f22" * 5, 10)
        assert db.search("100%", 10) == []


@pytest.mark.postgres
def test_only_one_works_on_a_case(address: str) -> None:
    with open_(address) as one, open_(address) as two:
        with one.only_one(1) as mine, two.only_one(1) as theirs, two.only_one(2) as other:
            assert (mine, theirs, other) == (True, False, True)
        with two.only_one(1) as mine:
            assert mine


@pytest.mark.postgres
def test_a_request_is_answered_once(address: str) -> None:
    """Yes and no at the same moment: only one of them counts."""
    with open_(address) as db:
        for _ in range(10):
            request = Gate(db).ask(1, A, Action.DETONATE, {}, "me")
            ready = threading.Barrier(2)
            kept: list[bool] = []

            def answer(yes: bool, number: int, wait: threading.Barrier, kept: list[bool]) -> None:
                with open_(address) as own:
                    gate = Gate(own)
                    wait.wait()
                    try:
                        gate.decide(number, approve=yes, who="me")
                    except Exception:  # whoever was second
                        return
                    kept.append(yes)

            threads = [
                threading.Thread(target=answer, args=[yes, request.id, ready, kept])
                for yes in (True, False)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert len(kept) == 1


@pytest.mark.postgres
def test_connections_are_used_again(address: str) -> None:
    for _ in range(3):
        open_(address).close()
    [waiting] = _ready[address]
    waiting.close()  # as if the server had been started again
    with open_(address) as db:
        assert db.cases() == []


@pytest.mark.postgres
def test_moving_the_cases(
    address: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("deadduck.core.database.connect_sqlite", connect_sqlite)
    monkeypatch.setenv("DEADDUCK_OPTIONAL", "team")
    home = tmp_path / "home"
    with Workspace(home) as workspace:
        cases = [workspace.open_case([(name, io.BytesIO(b"text"))]) for name in ("a", "b", "c")]
        file = workspace.db.appearances(cases[0].id)[0].artefact
        place = Evidence(file, EvidenceKind.OFFSET, 0, 1)
        run = workspace.db.save_run(
            Run(
                *(file, "x", "1", "{}", Outcome.OK, 0.5),
                findings=(Finding("Bad", Severity.LOW, Confidence.LOW, (place,)),),
            )
        )
        user = workspace.db.add_user("alice", Role.ANALYST)
        workspace.db.set_access(cases[0].id, user.id, Access.OWNER)
        request = Gate(workspace.db).ask(cases[0].id, file, Action.DETONATE, {}, "me")
        workspace.db.delete_case(cases[2].id)
    capsys.readouterr()
    assert cli.main(["--home", str(home), "team", "postgres", address]) == 0
    assert "Moved 2 cases" in capsys.readouterr().out
    assert (home / SETTINGS).stat().st_mode & 0o777 == 0o600
    assert address_in(home) == address
    assert not (home / "cases.db").exists()
    with Workspace(home) as workspace:
        assert workspace.db.cases() == cases[:2]
        assert workspace.db.runs(file) == [run]
        assert workspace.db.cases_of(user.id) == {cases[0].id: Access.OWNER}
        assert workspace.db.requests() == [request]
        assert workspace.db.create_case("new").id == cases[2].id + 1  # no number is used twice
        assert b"".join(workspace.store.read(file)) == b"text"
    assert cli.main(["--home", str(home), "team", "postgres", address]) == 1
    assert "already" in capsys.readouterr().err
    other = tmp_path / "other"
    assert cli.main(["--home", str(other), "team", "postgres", address]) == 1
    assert "another DeadDuck folder" in capsys.readouterr().err
    assert not (other / SETTINGS).exists()


@pytest.mark.postgres
def test_a_failed_move_changes_nothing(address: str, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    connect_sqlite(home / "cases.db").close()
    with sqlite3.connect(home / "cases.db") as old:
        old.execute("INSERT INTO cases (title, created) VALUES ('x', 'y')")
        old.execute("CREATE TABLE unknown (id INTEGER)")
        old.execute("INSERT INTO unknown VALUES (1)")
    old.close()
    with pytest.raises(DatabaseError, match="unknown"):
        move(home, address, "me")
    assert {path.name for path in home.iterdir()} == {"cases.db", "cases.db.lock"}
    with open_(address) as db:
        assert db.cases() == []


def test_settings_that_cannot_be_used(tmp_path: Path) -> None:
    path = tmp_path / SETTINGS
    assert address_in(tmp_path) is None
    path.write_text('[postgres]\naddress = "x"\n')
    path.chmod(0o644)
    with pytest.raises(DatabaseError, match="chmod 600"):
        address_in(tmp_path)
    path.chmod(0o600)
    assert address_in(tmp_path) == "x"
    for text in ("", "[postgres]", "postgres = 5", "[postgres]\naddress = 5", "\x00", "[a"):
        path.write_text(text)
        with pytest.raises(DatabaseError):
            address_in(tmp_path)


@pytest.mark.parametrize(
    ("address", "wanted"),
    [
        ("postgresql://db.example/x", "verify-full"),
        ("host=127.0.0.1,db.example", "verify-full"),
        ("postgresql://db.example/x?sslmode=require", "require"),
        ("postgresql://127.0.0.1/x", None),
        ("postgresql://localhost/x", None),
        ("dbname=x", None),
        ("host=localhost hostaddr=192.0.2.1", "verify-full"),
        ("service=cases", "verify-full"),
    ],
)
def test_other_computers_need_an_encrypted_connection(
    address: str, wanted: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    psycopg = pytest.importorskip("psycopg")
    given: list[dict[str, Any]] = []
    for name in ("PGHOST", "PGHOSTADDR", "PGSERVICE"):
        monkeypatch.delenv(name, raising=False)

    def connect(**more: Any) -> None:
        given.append(more)
        raise psycopg.OperationalError("nobody is there")

    monkeypatch.setattr(psycopg, "connect", connect)
    with pytest.raises(DatabaseError, match="does not let DeadDuck in"):
        connector(address, "me")(Path("unused"), None)
    assert given[0].get("sslmode") == wanted
    monkeypatch.setenv("PGHOST", "db.example")
    with pytest.raises(DatabaseError):
        connector("dbname=x", "me")(Path("unused"), None)
    assert given[1]["sslmode"] == "verify-full"

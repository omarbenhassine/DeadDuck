"""Accounts, sign-in and rights of a team."""

import re
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from deadduck.cli.main import build_parser
from deadduck.core import team as module
from deadduck.core.database import Database
from deadduck.core.model import Access, Role, User
from deadduck.core.team import (
    PER_ADDRESS,
    PER_NAME,
    WINDOW,
    BusyError,
    DeniedError,
    Team,
    TeamError,
    Throttle,
    check_password,
    hash_password,
    is_password,
)

from .test_cli import Desk, desk

__all__ = ["desk"]

GOOD = "correct horse battery"
HERE = "192.0.2.1"


class Office:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.time = datetime(2026, 12, 26, 12, tzinfo=UTC)
        self.seconds = 0.0
        self.team = Team(db, Throttle(lambda: self.seconds), lambda: self.time)

    def person(self, name: str, role: Role = Role.ANALYST) -> User:
        _, code = self.team.add(name, role)
        return self.team.join(code, GOOD, HERE)[0]


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "COST", 2)


@pytest.fixture
def office(tmp_path: Path) -> Iterator[Office]:
    with Database(tmp_path / "cases.db") as db:
        yield Office(db)


def test_the_real_cost_of_a_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "COST", 2**16)
    hashed = hash_password(GOOD)
    assert hashed.startswith("scrypt-65536-8-2$")
    assert GOOD not in hashed
    assert hashed != hash_password(GOOD)  # each has its own salt
    assert is_password(GOOD, hashed)
    assert not is_password(GOOD + " ", hashed)
    assert not is_password("", "")


@pytest.mark.parametrize(
    "password",
    [
        *(None, 5, "", "short password", "x" * 201, "aaaaabbbbbccccc", "alice alice 1234567"),
        *("My DeadDuck password", "horse battery \ud800 staple"),
    ],
)
def test_weak_passwords_are_refused(password: object) -> None:
    with pytest.raises(TeamError):
        check_password("alice", password)


def test_a_code_works_once(office: Office) -> None:
    user, code = office.team.add("Alice", Role.ANALYST)
    assert (user.name, user.role, user.password) == ("alice", Role.ANALYST, "")
    with pytest.raises(DeniedError):
        office.team.sign_in("alice", "", HERE)
    with pytest.raises(TeamError, match="between 15 and 200"):
        office.team.join(code, "weak", HERE)  # the code can be used again after this
    _, token = office.team.join(code, GOOD, HERE)
    assert office.team.who(token).name == "alice"
    with pytest.raises(DeniedError, match="wrong, used or too old"):
        office.team.join(code, GOOD, HERE)
    with pytest.raises(DeniedError):
        office.team.who(code)


def test_a_code_does_not_last(office: Office) -> None:
    _, code = office.team.add("alice", Role.ANALYST)
    office.time += timedelta(hours=25)
    with pytest.raises(DeniedError):
        office.team.join(code, GOOD, HERE)


def test_a_new_code_ends_everything_older(office: Office) -> None:
    user = office.person("alice")
    _, token = office.team.sign_in("ALICE", GOOD, HERE)
    old, new = office.team.new_code(user), office.team.new_code(user)
    for attempt in (
        lambda: office.team.who(token),
        lambda: office.team.sign_in("alice", GOOD, HERE),
        lambda: office.team.join(old, GOOD, HERE),
    ):
        with pytest.raises(DeniedError):
            attempt()
    assert office.team.join(new, "another good password", HERE)


def test_somebody_who_is_switched_off(office: Office) -> None:
    user = office.person("alice")
    _, token = office.team.sign_in("alice", GOOD, HERE)
    office.team.switch(user, on=False)
    with pytest.raises(DeniedError):
        office.team.who(token)
    with pytest.raises(DeniedError, match="the name or the password is wrong"):
        office.team.sign_in("alice", GOOD, HERE)
    with pytest.raises(TeamError, match="switched off"):
        office.team.new_code(office.team.user("alice"))
    office.team.switch(user, on=True)
    with pytest.raises(DeniedError):
        office.team.who(token)  # the old session stays over
    assert office.team.sign_in("alice", GOOD, HERE)


def test_sessions_end(office: Office) -> None:
    office.person("alice")
    _, token = office.team.sign_in("alice", GOOD, HERE)
    for _ in range(14):  # in use all the time
        office.time += timedelta(minutes=50)
        assert office.team.who(token)
    office.time += timedelta(minutes=50)
    with pytest.raises(DeniedError):
        office.team.who(token)
    _, token = office.team.sign_in("alice", GOOD, HERE)
    office.time += timedelta(minutes=61)
    with pytest.raises(DeniedError):
        office.team.who(token)
    _, token = office.team.sign_in("alice", GOOD, HERE)
    office.time -= timedelta(hours=1)  # a clock that was set back
    with pytest.raises(DeniedError):
        office.team.who(token)
    _, token = office.team.sign_in("alice", GOOD, HERE)
    office.team.sign_out(token)
    with pytest.raises(DeniedError):
        office.team.who(token)


@pytest.mark.sqlite
def test_nothing_secret_is_in_the_database(office: Office) -> None:
    _, code = office.team.add("alice", Role.ANALYST)
    _, token = office.team.join(code, GOOD, HERE)
    unused = office.team.add("bob", Role.ANALYST)[1]
    content = b"".join(p.read_bytes() for p in office.db.path.parent.glob("cases.db*"))
    assert b"alice" in content
    for secret in (code, token, unused, GOOD):
        assert secret.encode() not in content


def test_guessing_is_slowed_down(office: Office) -> None:
    office.person("alice")
    for _ in range(PER_ADDRESS):
        with pytest.raises(DeniedError):
            office.team.sign_in("alice", "wrong", HERE)
    with pytest.raises(BusyError):
        office.team.sign_in("alice", GOOD, HERE)
    with pytest.raises(BusyError):
        office.team.join("guess", GOOD, HERE)
    assert office.team.sign_in("alice", GOOD, "192.0.2.2")
    for number in range(PER_NAME - PER_ADDRESS):
        with pytest.raises(DeniedError):
            office.team.sign_in("alice", "wrong", f"198.51.100.{number}")
    with pytest.raises(BusyError):
        office.team.sign_in("alice", GOOD, "192.0.2.2")
    office.seconds += WINDOW + 1
    assert office.team.sign_in("alice", GOOD, HERE)


def test_right_passwords_are_not_counted(office: Office) -> None:
    office.person("alice")
    for _ in range(PER_NAME + 5):
        office.team.sign_in("alice", GOOD, HERE)


def test_guesses_at_the_same_moment_are_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    throttle, allowed = Throttle(), []

    def guess() -> None:
        try:
            throttle.begin("alice", HERE)
        except BusyError:
            return
        allowed.append(1)

    threads = [threading.Thread(target=guess) for _ in range(100)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(allowed) == PER_ADDRESS


def test_the_throttle_forgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_TRACKED", 10)
    throttle = Throttle()
    for number in range(100):
        throttle.begin(f"name{number}", f"address{number}")
    assert len(throttle._failed) <= 10


@pytest.mark.parametrize(
    "name", ["", "a b", "-a", "ä", "\u0430lice", "x" * 33, "a\n", "root (cli)"]
)
def test_names_are_plain(office: Office, name: str) -> None:
    with pytest.raises(TeamError):
        office.team.add(name, Role.ANALYST)


def test_two_people_cannot_have_one_name(office: Office) -> None:
    office.team.add("alice", Role.ANALYST)
    with pytest.raises(TeamError, match="already"):
        office.team.add("Alice", Role.READER)


def test_rights(office: Office) -> None:
    alice, bob, rita = office.person("alice"), office.person("bob"), office.person("rita")
    first, second = office.db.create_case("one").id, office.db.create_case("two").id
    office.team.give(first, alice, Access.OWNER)
    office.team.give(first, bob, Access.READER)
    assert office.team.rights(alice) == {first: Access.OWNER}
    assert office.team.rights(bob) == {first: Access.READER}
    assert office.team.rights(rita) == {}
    for access in (None, Access.EDITOR):
        with pytest.raises(TeamError, match="only owner"):
            office.team.give(first, alice, access)
    office.team.give(first, bob, Access.OWNER)
    office.team.give(first, alice, None)
    assert office.team.rights(alice) == {}
    office.team.give(second, alice, Access.OWNER)
    office.db.delete_case(first)
    assert office.team.rights(bob) == {}
    assert office.team.rights(alice) == {second: Access.OWNER}


def test_an_owner_who_is_switched_off_does_not_count(office: Office) -> None:
    alice, bob = office.person("alice"), office.person("bob")
    case = office.db.create_case("one").id
    office.team.give(case, alice, Access.OWNER)
    office.team.give(case, bob, Access.OWNER)
    office.team.switch(alice, on=False)
    with pytest.raises(TeamError, match="only owner"):
        office.team.give(case, bob, None)
    with pytest.raises(TeamError, match="switched off"):
        office.team.give(case, office.team.user("alice"), Access.EDITOR)
    office.team.give(case, alice, None)


def test_a_reader_never_does_more(office: Office) -> None:
    rita = office.person("rita", Role.READER)
    case = office.db.create_case("one").id
    with pytest.raises(TeamError, match="can only read"):
        office.team.give(case, rita, Access.EDITOR)
    office.db.set_access(case, rita.id, Access.OWNER)
    assert office.team.rights(rita) == {case: Access.READER}


def test_what_access_covers() -> None:
    held = [[have.covers(want) for want in Access] for have in Access]
    assert held == [[True, False, False], [True, True, False], [True, True, True]]


def test_the_commands(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    code, text = desk.run("team", "add", "alice")
    assert (code, "set DEADDUCK_OPTIONAL=team" in text) == (1, True)
    assert "team" not in build_parser().format_help()
    monkeypatch.setenv("DEADDUCK_OPTIONAL", "team")
    assert "Manage the people" in build_parser().format_help()
    assert "Nobody has an account" in desk.run("team", "list")[1]
    desk.run("scan", "--quick", desk.file("note", "secret title"))
    code, text = desk.run("team", "add", "alice")
    assert code == 0
    found = re.search(r"^ {4}(\S{32})$", text, re.M)
    assert found
    with desk.open() as workspace:
        assert Team(workspace.db).join(found[1], GOOD, HERE)
    assert len(desk.json("team", "add", "rita", "--reader")["code"]) == 32
    assert "can only read" in desk.run("team", "give", "rita", "1")[1]
    assert (
        "Case 0001: alice is now owner." in desk.run("team", "give", "alice", "1", "--as=owner")[1]
    )
    assert "rita is now reader" in desk.run("team", "give", "rita", "1", "--as", "reader")[1]
    assert "no case 7" in desk.run("team", "give", "rita", "1", "7")[1]
    assert "no user bob" in desk.run("team", "off", "bob")[1]
    assert "Switched rita off." in desk.run("team", "off", "rita")[1]
    assert desk.json("team", "take", "rita", "1") == {"name": "rita", "cases": [1]}
    assert [
        (p["name"], p["ready"], p["active"], p["cases"]) for p in desk.json("team", "list")
    ] == [
        ("alice", True, True, 1),
        ("rita", False, False, 0),
    ]
    text = desk.run("team", "list")[1]
    assert "switched off" in text
    assert "On" in desk.run("team", "on", "rita")[1].title()
    assert "code" in desk.json("team", "reset", "rita")
    text = desk.run("team", "journal")[1]
    assert "case 0001: alice is now owner" in text
    assert "made the account rita (reader)" in text
    assert "secret" not in text
    assert len(desk.run("team", "journal", "--last", "2")[1].splitlines()) == 2

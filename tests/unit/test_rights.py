"""What each account can reach through the server: its own cases, and nothing about the others."""

import io
import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from deadduck.api.service import Problem, Request, Route, Saved, Service
from deadduck.api.work import Line
from deadduck.core.analyse import Analyser
from deadduck.core.model import Access, Role, User
from deadduck.core.workspace import Workspace

from .test_schedule import ALL, FakeAnalyser

SECRET = b"a note that only alice has, with http://secret.example/x"
COMMON = b"a file that both of them have, and that is long enough to count " * 3


class Office:
    """A server's service, with alice and bob, who each have a case, and rita, who only reads."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.line = Line(self.open)
        self.service = Service(self.open, self.line)
        with self.open() as workspace:
            self.people = {
                name: workspace.db.add_user(name, role)
                for name, role in (
                    ("alice", Role.ANALYST),
                    ("bob", Role.ANALYST),
                    ("rita", Role.READER),
                )
            }

    def open(self) -> Workspace:
        workspace = Workspace(self.home, ALL)
        workspace.analyser = cast(Analyser, FakeAnalyser(workspace.store))
        return workspace

    def ask(self, name: str, method: str, path: str, asked: object = None, **query: str) -> Any:
        body = b"" if asked is None else json.dumps(asked).encode()
        return self._send(name, method, path, body, query)

    def _send(
        self, name: str, method: str, path: str, body: bytes, query: dict[str, str] | None = None
    ) -> Any:
        user: User | None = self.people.get(name)
        return self.service.answer(
            method, path, Request(query or {}, io.BytesIO(body), len(body)), user
        )

    def upload(self, name: str, **files: bytes) -> int:
        listed = [{"name": title, "size": len(content)} for title, content in files.items()]
        head = json.dumps({"files": listed, "quick": True}).encode() + b"\n"
        made: int = self._send(name, "POST", "/cases", head + b"".join(files.values()))["id"]
        self.settle(made)
        return made

    def settle(self, case: int) -> None:
        for _ in range(1000):
            if not self.line.busy(case):
                return
            time.sleep(0.005)
        raise AssertionError("the scan does not end")

    def refused(self, name: str, method: str, path: str, asked: object = None) -> tuple[int, str]:
        with pytest.raises(Problem) as caught:
            self.ask(name, method, path, asked)
        return caught.value.status, caught.value.message


@pytest.fixture
def office(tmp_path: Path) -> Iterator[Office]:
    made = Office(tmp_path / "home")
    yield made
    made.line.close()


def sample(office: Office, name: str, case: int, title: str) -> str:
    files = office.ask(name, "GET", f"/cases/{case}")["files"]
    return next(str(file["sha256"]) for file in files if title in json.dumps(file))


def filled(route: Route, case: int, file: str) -> str:
    """An address that fits a route."""
    path = route.path.replace(r"(?P<case>\d{1,9})", str(case))
    path = path.replace("(?P<file>[0-9a-f]{64})", file).replace(r"(?P<number>\d{1,9})", "1")
    return path.replace(r"\.(?P<kind>html|json|stix)", ".json")


def test_every_route_about_a_case_or_a_file_names_a_right(office: Office) -> None:
    for route in office.service.routes:
        about = "?P<case>" in route.path or "?P<file>" in route.path
        assert isinstance(route.needs, Access) == about, route.path
        if route.method != "GET" and route.path not in ("/cases", "/practice"):
            assert route.needs in (Access.EDITOR, Access.OWNER), route.path


def test_what_is_not_yours_does_not_exist(office: Office) -> None:
    case = office.upload("alice", note=SECRET)
    file = sample(office, "alice", case, "note")
    nothing = 0
    for route in office.service.routes:
        if not isinstance(route.needs, Access):
            continue
        for name in ("bob", "rita"):
            here = office.refused(name, route.method, filled(route, case, file), {})
            gone = office.refused(name, route.method, filled(route, 99, "0" * 64), {})
            assert here[0] == gone[0] == 404
            assert here[1] == gone[1].replace("99", str(case))
            nothing += 1
    assert nothing > 30
    assert office.ask("alice", "GET", f"/cases/{case}")["access"] == "owner"


@pytest.mark.parametrize("held", list(Access))
def test_what_each_right_allows(office: Office, held: Access) -> None:
    case = office.upload("alice", note=SECRET)
    file = sample(office, "alice", case, "note")
    office.ask("alice", "PUT", f"/cases/{case}/members", {"name": "bob", "access": held})
    routes = [route for route in office.service.routes if isinstance(route.needs, Access)]
    for route in sorted(routes, key=lambda route: route.method == "DELETE"):  # deleting comes last
        assert isinstance(route.needs, Access)
        try:
            office.ask("bob", route.method, filled(route, case, file), {}, start="0", text="a")
            status = 200
        except Problem as problem:
            status = problem.status
        office.settle(case)
        assert (status == 403) == (not held.covers(route.needs)), route.path


def test_lists_and_searches_show_only_your_own(office: Office) -> None:
    first = office.upload("alice", note=SECRET, common=COMMON)
    second = office.upload("bob", common=COMMON)
    for name, own in (("alice", [first]), ("bob", [second]), ("rita", [])):
        assert [case["id"] for case in office.ask(name, "GET", "/cases")] == own
        for text in ("common", "note", "secret", sample(office, "alice", first, "common")):
            answer = office.ask(name, "GET", "/search", text=text)
            assert {row["case"] for row in answer["found"]} <= set(own), (name, text)
            assert {case["id"] for case in answer["cases"]} <= set(own), (name, text)
    assert office.ask("alice", "GET", "/search", text="note")["found"]


def test_related_cases_that_are_not_yours_stay_hidden(office: Office) -> None:
    first = office.upload("alice", common=COMMON)
    second = office.upload("bob", common=COMMON)
    assert office.ask("bob", "GET", f"/cases/{second}/related") == []
    assert [c["case"] for c in office.ask("nobody", "GET", f"/cases/{second}/related")] == [first]
    office.ask("alice", "PUT", f"/cases/{first}/members", {"name": "bob", "access": "reader"})
    assert [c["case"] for c in office.ask("bob", "GET", f"/cases/{second}/related")] == [first]


def test_a_file_is_reached_through_the_best_case(office: Office) -> None:
    first, second = (office.upload(name, common=COMMON) for name in ("alice", "bob"))
    file = sample(office, "bob", second, "common")
    assert isinstance(office.ask("bob", "POST", f"/files/{file}/export"), Saved)
    office.ask("bob", "DELETE", f"/cases/{second}")
    assert office.refused("bob", "GET", f"/files/{file}/bytes") == (404, "there is no such file")
    office.ask("alice", "PUT", f"/cases/{first}/members", {"name": "bob", "access": "reader"})
    assert office.ask("bob", "GET", f"/files/{file}/bytes").content == COMMON
    assert office.refused("bob", "POST", f"/files/{file}/export")[0] == 403


def test_two_analysts_share_a_case(office: Office) -> None:
    """The exit test of phase 5."""
    case = office.upload("alice", note=SECRET)
    path = f"/cases/{case}/members"
    assert office.ask("alice", "GET", path) == [
        {"name": "alice", "active": True, "access": "owner"}
    ]
    office.ask("alice", "PUT", path, {"name": "bob", "access": "editor"})
    office.ask("bob", "PUT", f"/cases/{case}/notes", {"text": "seen by bob"})
    assert office.ask("alice", "GET", f"/cases/{case}/notes")["text"] == "seen by bob"
    assert office.refused("bob", "DELETE", f"/cases/{case}")[0] == 403
    assert office.refused("bob", "PUT", path, {"name": "bob", "access": "owner"})[0] == 403
    office.ask("alice", "PUT", path, {"name": "bob", "access": None})
    assert office.refused("bob", "GET", f"/cases/{case}")[0] == 404
    assert "only owner" in office.refused("alice", "PUT", path, {"name": "alice"})[1]
    assert (
        "can only read"
        in office.refused("alice", "PUT", path, {"name": "rita", "access": "editor"})[1]
    )
    for asked in (
        {},
        {"name": 5},
        {"name": "bob", "access": "king"},
        {"name": "bob", "access": []},
    ):
        assert office.refused("alice", "PUT", path, asked)[0] == 400
    with office.open() as workspace:
        journal = [(entry.who, entry.what, entry.case_id) for entry in workspace.db.journal(100)]
    assert journal == [
        ("alice", "opened it", case),
        ("alice", "bob is now editor", case),
        ("bob", "changed the notes", case),
        ("alice", "bob no longer sees it", case),
    ]


def test_notes_of_somebody_else_are_not_overwritten(office: Office) -> None:
    case = office.upload("alice", note=SECRET)
    path = f"/cases/{case}/notes"
    was = office.ask("alice", "GET", path)
    first = office.ask("alice", "PUT", path, {"text": "one", "was": was})
    status, message = office.refused("alice", "PUT", path, {"text": "two", "was": was})
    assert (status, "Somebody else changed" in message) == (409, True)
    office.ask("alice", "PUT", path, {"text": "two", "left_out": [3], "was": first})
    assert office.ask("alice", "GET", path) == {"text": "two", "left_out": (3,)}


def test_a_reader_opens_no_cases(office: Office) -> None:
    assert office.refused("rita", "POST", "/cases") == (403, "your account can only read cases")
    assert office.refused("rita", "GET", "/people")[0] == 403
    assert office.ask("rita", "GET", "/me") == {"name": "rita", "role": "reader"}
    assert [person["name"] for person in office.ask("bob", "GET", "/people")] == [
        *("alice", "bob", "rita")
    ]


def test_each_analyst_gets_a_practice_case_of_their_own(office: Office) -> None:
    assert office.refused("rita", "POST", "/practice")[0] == 403
    first = office.ask("alice", "POST", "/practice")["id"]
    second = office.ask("bob", "POST", "/practice")["id"]
    assert first != second
    assert office.ask("alice", "POST", "/practice")["id"] == first
    assert office.ask("bob", "GET", f"/cases/{second}")["access"] == "owner"
    office.settle(first)
    office.settle(second)


def test_one_analyst_needs_none_of_this(office: Office) -> None:
    case = office.upload("alice", note=SECRET)
    assert office.ask("nobody", "GET", "/me") == {"name": "", "role": "analyst"}
    assert office.ask("nobody", "GET", f"/cases/{case}")["access"] == "owner"
    assert "only one analyst" in office.refused("nobody", "PUT", f"/cases/{case}/members", {})[1]
    with office.open() as workspace:
        before = workspace.db.journal(100)
        office.ask("nobody", "DELETE", f"/cases/{case}")
        assert workspace.db.journal(100) == before

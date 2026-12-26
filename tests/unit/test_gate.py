import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from deadduck.core.database import Database, DatabaseError
from deadduck.core.gate import MAX_WAITING, Action, Gate, Permit, RefusedError, State
from deadduck.core.model import Appearance, Artefact, Request

A = "a" * 64
PLAN = {"sandbox": "http://192.0.2.1", "network": "simulated"}


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 12, 26, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.at

    def move(self, **more: float) -> None:
        self.at += timedelta(**more)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def gate(tmp_path: Path, clock: Clock) -> Iterator[Gate]:
    with Database(tmp_path / "cases.db") as db:
        yield Gate(db, clock)


def ask(gate: Gate) -> Request:
    return gate.ask(1, A, Action.DETONATE, PLAN, "somebody")


def permit(gate: Gate, request: Request, **changes: str) -> Permit:
    plan = {**PLAN, **changes}
    return gate.permit(request.id, A, Action.DETONATE, plan, "DeadDuck")


def test_an_approval_works_once_and_is_on_record(gate: Gate, clock: Clock) -> None:
    request = ask(gate)
    with pytest.raises(RefusedError, match=r"not approved \(waiting\)"):
        permit(gate, request)
    clock.move(minutes=5)
    gate.decide(request.id, approve=True, who="Dana")
    clock.move(minutes=5)
    used = permit(gate, request).request
    assert [(step.name, step.who) for step in used.steps] == [
        ("asked", "somebody"),
        ("approved", "Dana"),
        ("used", "DeadDuck"),
    ]
    with pytest.raises(RefusedError, match="used"):
        permit(gate, request)


@pytest.mark.parametrize("change", [{"network": "live"}, {"sandbox": "x"}, {"more": "x"}])
def test_an_approval_is_for_one_exact_plan(gate: Gate, change: dict[str, str]) -> None:
    request = ask(gate)
    gate.decide(request.id, approve=True, who="Dana")
    with pytest.raises(RefusedError, match="something else"):
        permit(gate, request, **change)
    with pytest.raises(RefusedError, match="something else"):
        gate.permit(request.id, "b" * 64, Action.DETONATE, PLAN, "DeadDuck")
    permit(gate, request)  # and the wrong tries did not use it up


def test_a_decision_is_final(gate: Gate) -> None:
    request = ask(gate)
    gate.decide(request.id, approve=False, who="Dana")
    with pytest.raises(RefusedError, match="refused"):
        gate.decide(request.id, approve=True, who="Dana")
    with pytest.raises(RefusedError, match="refused"):
        permit(gate, request)
    with pytest.raises(RefusedError, match="no request 9"):
        gate.decide(9, approve=True, who="Dana")


@pytest.mark.parametrize("move", [{"minutes": 61}, {"minutes": -1}])
def test_an_approval_does_not_last(gate: Gate, clock: Clock, move: dict[str, float]) -> None:
    request = ask(gate)
    gate.decide(request.id, approve=True, who="Dana")
    clock.move(**move)
    with pytest.raises(RefusedError, match="expired"):
        permit(gate, request)


def test_an_old_request_cannot_be_approved(gate: Gate, clock: Clock) -> None:
    request = ask(gate)
    clock.move(hours=25)
    assert gate.state(request) is State.EXPIRED
    with pytest.raises(RefusedError, match="expired"):
        gate.decide(request.id, approve=True, who="Dana")


def test_two_at_the_same_moment(
    tmp_path: Path, gate: Gate, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    request = ask(gate)
    gate.decide(request.id, approve=True, who="Dana")
    with Database(tmp_path / "cases.db") as db:
        other = Gate(db, clock)
        # The other one read the approval before it was used.
        seen = other.request(request.id)
        monkeypatch.setattr(other, "request", lambda number: seen)
        permit(gate, request)
        with pytest.raises(RefusedError, match="same moment"):
            permit(other, request)


def test_requests_cannot_pile_up(gate: Gate) -> None:
    for _ in range(MAX_WAITING):
        ask(gate)
    with pytest.raises(RefusedError, match="already wait"):
        ask(gate)
    gate.decide(1, approve=False, who="Dana")
    ask(gate)


def test_nobody_else_makes_permits(gate: Gate) -> None:
    with pytest.raises(TypeError):
        Permit(ask(gate), object())


def test_the_record_outlives_the_case_and_cannot_change(tmp_path: Path, clock: Clock) -> None:
    with Database(tmp_path / "cases.db") as db:
        case = db.create_case("x")
        db.add_artefact(case.id, Artefact(A, 1), Appearance(A, "x"))
        request = Gate(db, clock).ask(case.id, A, Action.DETONATE, PLAN, "somebody")
        db.delete_case(case.id)
        assert db.requests() == [request]
        for change in (
            "DELETE FROM steps",
            "DELETE FROM requests",
            "UPDATE steps SET who = 'x'",
            "UPDATE requests SET plan = '{}'",
        ):
            with pytest.raises((sqlite3.Error, DatabaseError), match="cannot be changed"):
                db._db.execute(change)
        assert db.requests() == [request]

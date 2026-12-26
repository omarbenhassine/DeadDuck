"""The policy gate. Nothing risky happens without a permit, and only an approval gives one.

An approval is for one file, one action and one exact plan. It works once, and not for long.
Every request and decision stays on record.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from deadduck.core.database import Database
from deadduck.core.model import Request, Step, now

APPROVAL_LASTS = timedelta(hours=1)
REQUEST_LASTS = timedelta(days=1)
MAX_WAITING = 20  # so that a program that asks cannot bury the analyst in requests


class Action(StrEnum):
    DETONATE = "detonate"  # run a file in a sandbox


class State(StrEnum):
    WAITING = "waiting"
    APPROVED = "approved"
    REFUSED = "refused"
    USED = "used"
    EXPIRED = "expired"


class RefusedError(Exception):
    """The gate does not allow this."""


_KEY = object()


@dataclass(frozen=True)
class Permit:
    """Leave to do one thing once. Only the gate makes these."""

    request: Request
    _key: object = field(repr=False)

    def __post_init__(self) -> None:
        if self._key is not _KEY:
            raise TypeError("only the gate makes permits")


class Gate:
    def __init__(self, db: Database, clock: Callable[[], datetime] = now) -> None:
        self._db = db
        self._clock = clock

    def ask(
        self, case_id: int, artefact: str, action: Action, plan: Mapping[str, str], who: str
    ) -> Request:
        if sum(self.state(request) is State.WAITING for request in self._db.requests()) >= (
            MAX_WAITING
        ):
            raise RefusedError(f"{MAX_WAITING} requests already wait for an answer")
        return self._db.add_request(case_id, artefact, action, dict(plan), who, self._clock())

    def state(self, request: Request) -> State:
        steps = {step.name: step.at for step in request.steps}
        for name in ("used", "refused"):
            if name in steps:
                return State(name)
        waited = self._clock() - steps.get("approved", steps["asked"])
        # A clock that was set back must not make an approval last longer.
        if not timedelta(0) <= waited <= (APPROVAL_LASTS if "approved" in steps else REQUEST_LASTS):
            return State.EXPIRED
        return State.APPROVED if "approved" in steps else State.WAITING

    def decide(self, number: int, *, approve: bool, who: str) -> Request:
        request = self.request(number)
        if (state := self.state(request)) is not State.WAITING:
            raise RefusedError(f"request {number} no longer waits for an answer ({state.value})")
        return self._step(request, "approved" if approve else "refused", who)

    def permit(
        self, number: int, artefact: str, action: Action, plan: Mapping[str, str], who: str
    ) -> Permit:
        """Use up an approval, if it is for exactly this."""
        request = self.request(number)
        if (state := self.state(request)) is not State.APPROVED:
            raise RefusedError(f"request {number} is not approved ({state.value})")
        if (request.artefact, request.action, request.plan) != (artefact, action, dict(plan)):
            raise RefusedError(f"request {number} was approved for something else")
        return Permit(self._step(request, "used", who), _KEY)

    def request(self, number: int) -> Request:
        request = self._db.request(number)
        if request is None:
            raise RefusedError(f"there is no request {number}")
        return request

    def _step(self, request: Request, name: str, who: str) -> Request:
        if not self._db.add_step(request.id, Step(name, who, self._clock())):
            raise RefusedError(f"request {request.id} was answered or used at the same moment")
        return self.request(request.id)

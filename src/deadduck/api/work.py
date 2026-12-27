"""Runs scans one after the other in the background, quick checks of every case first."""

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from deadduck.core.model import Case
from deadduck.core.schedule import CaseBusyError, Progress, StoppedError
from deadduck.core.trouble import in_plain_words
from deadduck.core.workspace import Workspace, with_passwords

type Opener = Callable[[], Workspace]


@dataclass(frozen=True)
class State:
    """What is going on with a case right now."""

    phase: str = "idle"  # or "waiting", "quick", "slow"
    done: int = 0
    left: int = 0
    plugin: str = ""  # the last one that finished
    error: str = ""  # why the last scan ended early


@dataclass
class _Order:
    case: Case
    slow: bool
    more: bool = False  # a slow pass is to follow
    again: bool = False  # try what failed once more
    program: str = ""  # only take this file apart
    stop: threading.Event = field(default_factory=threading.Event)


class Line:
    """The cases that wait for a scan, and the thread that works through them."""

    def __init__(self, opener: Opener) -> None:
        self._opener = opener
        self._news = threading.Condition()
        self._waiting: list[_Order] = []
        self._current: _Order | None = None
        self._states: dict[int, State] = {}
        # Kept only in memory, so that a later scan opens the same files again.
        self._passwords: dict[int, list[str]] = {}
        self._closed = False
        self._thread = threading.Thread(target=self._work, name="scans", daemon=True)
        self._thread.start()

    def add(
        self,
        case: Case,
        *,
        quick: bool = False,
        again: bool = False,
        passwords: Sequence[str] = (),
    ) -> None:
        with self._news:
            self._put(_Order(case, slow=False, more=not quick, again=again))
            known = self._passwords.setdefault(case.id, [])
            known += [word for word in passwords if word not in known]

    def decompile(self, case: Case, sha256: str) -> None:
        with self._news:
            self._put(_Order(case, slow=True, program=sha256))

    def _put(self, order: _Order) -> None:
        if self._busy(order.case.id):
            raise CaseBusyError("this case is being worked on already")
        self._waiting.append(order)
        self._states[order.case.id] = State("waiting")
        self._news.notify()

    def stop(self, case_id: int) -> None:
        """Give up a case's scan. What is finished stays."""
        with self._news:
            if any(order.case.id == case_id for order in self._waiting):
                self._waiting = [o for o in self._waiting if o.case.id != case_id]
                self._states[case_id] = State()
            if self._current and self._current.case.id == case_id:
                self._current.more = False
                self._current.stop.set()

    def state(self, case_id: int) -> State:
        with self._news:
            return self._states.get(case_id, State())

    def busy(self, case_id: int) -> bool:
        with self._news:
            return self._busy(case_id)

    def forget(self, case_id: int) -> None:
        with self._news:
            self._states.pop(case_id, None)
            self._passwords.pop(case_id, None)

    def close(self) -> None:
        """Stop everything, and wait until the running workers are gone."""
        with self._news:
            self._closed = True
            self._waiting.clear()
            if self._current:
                self._current.stop.set()
            self._news.notify()
        self._thread.join()

    def _busy(self, case_id: int) -> bool:
        current = self._current is not None and self._current.case.id == case_id
        return current or any(order.case.id == case_id for order in self._waiting)

    def _work(self) -> None:
        while True:
            with self._news:
                self._news.wait_for(lambda: self._waiting or self._closed)
                if self._closed:
                    return
                order = min(self._waiting, key=lambda waiting: waiting.slow)
                self._waiting.remove(order)
                self._current = order
                phase = "slow" if order.slow else "quick"
                self._states[order.case.id] = State(phase)
                passwords = list(self._passwords.get(order.case.id, ()))
            error = self._scan(order, passwords)
            with self._news:
                self._current = None
                self._states[order.case.id] = State(error=error)
                if order.more and not error and not self._closed:
                    self._waiting.append(_Order(order.case, slow=True))
                    self._states[order.case.id] = State("waiting")

    def _scan(self, order: _Order, passwords: list[str]) -> str:
        """Returns why it ended early, or an empty text."""

        def report(progress: Progress) -> None:
            with self._news:
                self._states[order.case.id] = replace(
                    self._states[order.case.id],
                    done=progress.done,
                    left=progress.left,
                    plugin=progress.job.plugin,
                )

        options: dict[str, Any] = {}
        try:
            with self._opener() as workspace:
                if problem := workspace.missing_tool():
                    return problem
                if order.program:
                    workspace.decompile(
                        order.case, order.program, report=report, stopped=order.stop.is_set
                    )
                    return ""
                workspace.scan(
                    order.case,
                    slow=order.slow,
                    again=order.again,
                    options=with_passwords(options, passwords),
                    report=report,
                    stopped=order.stop.is_set,
                )
        except StoppedError:
            return "" if self._closed else "Stopped. What was finished is kept."
        except Exception as error:  # One broken case must not end the work on the others.
            return in_plain_words(error)
        return ""

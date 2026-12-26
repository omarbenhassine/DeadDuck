"""Runs a file in the sandbox, from the plan to the results in the case."""

import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace

from deadduck.core.gate import Action, Gate, Permit
from deadduck.core.model import Appearance, Detonation, DetonationState, How, Request
from deadduck.core.store import StoreError, TooLargeError
from deadduck.core.workspace import Workspace
from deadduck.sandbox.cape import FAILED, FINISHED, Cape, LineError
from deadduck.sandbox.settings import SandboxError, Settings

MB = 1024 * 1024
SHORTEST, LONGEST = 30, 1800  # seconds
EXTRA = 45 * 60  # seconds to wait for a free machine and for the report
LARGEST = 128 * MB  # CAPE's own usual limit for a sample
RESULTS = {  # what to fetch, under which name, how it came to be, and its limit
    "pcap": ("network.pcap", How.REPORTED, 512 * MB),
    "payloadfiles": ("payloads.zip", How.UNPACKED, 512 * MB),
    "dropped": ("dropped-files.zip", How.DROPPED, 512 * MB),
}
LARGEST_REPORT = 256 * MB


@dataclass(frozen=True)
class Outcome:
    detonation: Detonation
    missing: tuple[str, ...] = ()  # what could not be fetched


def plan(settings: Settings, mode: str, seconds: int, machine: str = "") -> dict[str, str]:
    """Everything that the analyst approves."""
    if not SHORTEST <= seconds <= LONGEST:
        raise SandboxError(f"a run takes from {SHORTEST} to {LONGEST} seconds")
    made = {
        "sandbox": settings.address,
        "network": mode,
        "route": settings.route(mode),
        "seconds": str(seconds),
    }
    return {**made, "machine": machine} if machine else made


class Detonator:
    def __init__(self, workspace: Workspace, cape: Cape, gate: Gate, who: str) -> None:
        self._db = workspace.db
        self._store = workspace.store
        self._cape = cape
        self._gate = gate
        self._who = who

    def start(self, request: Request) -> Detonation:
        """Send the file. This uses up the approval, even if the sandbox then refuses."""
        artefact = self._db.artefact(request.artefact)
        if artefact is None or self._db.case(request.case_id) is None:
            raise SandboxError("the file or its case has been deleted")
        if artefact.size > LARGEST:
            raise SandboxError(f"the file is larger than {LARGEST // MB} MB")
        name = next(
            a.name for a in self._db.appearances(request.case_id) if a.artefact == artefact.sha256
        )
        permit = self._gate.permit(
            request.id, artefact.sha256, Action.DETONATE, request.plan, self._who
        )
        return self._send(permit, name, artefact.size)

    def _send(self, permit: Permit, name: str, size: int) -> Detonation:
        request = permit.request
        chunks = self._store.read(request.artefact)
        try:
            tasks = tuple(self._cape.send(permit, name, size, chunks))
        except LineError as error:
            raise SandboxError(
                f"{error}. The file may have arrived: look in CAPE whether it runs"
            ) from None
        started = Detonation(request.id, request.case_id, request.artefact, tasks, request.plan)
        self._db.save_detonation(started)
        return started

    def wait(
        self,
        started: Detonation,
        report: Callable[[str], None],
        pause: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> Outcome:
        """Wait until the sandbox is done, and put what it found into the case."""
        end = clock() + int(started.plan["seconds"]) + EXTRA
        for task in started.tasks:
            misses = 0
            while True:
                try:
                    state = self._cape.status(task)
                    misses = 0
                except SandboxError:
                    # The network can fail for a moment during a long wait.
                    misses += 1
                    if misses >= 5:
                        raise
                    state = "not answering"
                report(f"Sandbox task {task}: {state.replace('_', ' ')}")
                if state in FINISHED:
                    break
                if state in FAILED:
                    return self._end(started, DetonationState.FAILED, state.replace("_", " "))
                if clock() > end:
                    raise SandboxError(
                        f"task {task} is still not done. To look again later: deadduck collect"
                    )
                pause(10)
        return self.collect(started)

    def collect(self, started: Detonation) -> Outcome:
        missing = []
        for task in started.tasks:
            with self._cape.report(task) as source:
                self._keep(started, "sandbox-report.json", How.REPORTED, source, LARGEST_REPORT)
            for what, (name, how, limit) in RESULTS.items():
                try:
                    with self._cape.files(task, what) as found:
                        if found is None:
                            missing.append(name)
                        else:
                            self._keep(started, name, how, found, limit)
                except LineError:
                    raise  # it can be fetched later
                except (SandboxError, TooLargeError) as error:
                    missing.append(f"{name} ({error})")
        done = self._end(started, DetonationState.FINISHED, "")
        return replace(done, missing=tuple(missing))

    def _keep(self, started: Detonation, name: str, how: How, source: object, limit: int) -> None:
        artefact = self._store.add(source, limit)  # type: ignore[arg-type]
        place = Appearance(artefact.sha256, name, started.artefact, how)
        try:
            self._db.add_artefact(started.case_id, artefact, place)
        except BaseException:
            if self._db.artefact(artefact.sha256) is None:
                with suppress(StoreError):
                    self._store.remove(artefact.sha256)
            raise

    def _end(self, started: Detonation, state: DetonationState, message: str) -> Outcome:
        ended = replace(started, state=state, message=message)
        self._db.save_detonation(ended)
        return Outcome(ended)

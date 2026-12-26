"""Claims that an AI makes about a case. Code checks what each one rests on.

A claim must cite at least one of these, and everything it cites must exist in the case:

    F-12       a finding
    E-7-31     event 31 of run 7

That shows that the evidence is real, and not that the claim follows from it. So a claim is shown
as an unconfirmed suggestion until the analyst has judged it, and never counts in a verdict.
"""

import re
from collections.abc import Sequence

from deadduck.core.database import Database
from deadduck.core.model import Answer, Event, Finding, Run, Suggestion
from deadduck.core.text import printable
from deadduck.core.verdict import latest_jobs

LONGEST = 500
MAX_CITES = 10
MAX_WAITING = 50  # in one case, so that a program cannot bury the analyst in claims
CITE = re.compile(r"F-(?P<finding>[1-9]\d{0,17})|E-(?P<run>[1-9]\d{0,17})-(?P<event>\d{1,9})")


class SuggestError(Exception):
    """The claim is not kept, and why."""


def current_runs(db: Database, case_id: int) -> dict[int, Run]:
    """The newest run of each plugin on each file of a case, by number."""
    return {
        job.run_id: db.run(job.run_id) for job in latest_jobs(db, case_id) if job.run_id is not None
    }


def cited(runs: dict[int, Run], cite: str) -> tuple[Run, Finding | Event] | None:
    """What a citation points to in these runs, or None."""
    found = CITE.fullmatch(cite)
    if found is None:
        return None
    if number := found["finding"]:
        for run in runs.values():
            for finding in run.findings:
                if finding.id == int(number):
                    return run, finding
        return None
    of_event = runs.get(int(found["run"]))
    for event in of_event.events if of_event else ():
        if of_event and event.number == int(found["event"]):
            return of_event, event
    return None


def suggest(
    db: Database, case_id: int, claim: str, cites: Sequence[str], source: str
) -> Suggestion:
    """Keep a claim, if everything that it cites is in the case. Raises SuggestError if not."""
    claim = printable(claim.strip(), LONGEST)
    if not claim:
        raise SuggestError("a claim needs words")
    wanted = list(dict.fromkeys(cites))
    if not 0 < len(wanted) <= MAX_CITES:
        raise SuggestError(f"a claim must cite between 1 and {MAX_CITES} findings or events")
    runs = current_runs(db, case_id)
    if wrong := [cite for cite in wanted if cited(runs, cite) is None]:
        raise SuggestError(f"not in this case: {printable(', '.join(wrong), 200)}")
    earlier = db.suggestions(case_id)
    if any(made.claim == claim and made.cites == tuple(wanted) for made in earlier):
        raise SuggestError("this was suggested before")
    if sum(made.state is Answer.WAITING for made in earlier) >= MAX_WAITING:
        raise SuggestError(f"{MAX_WAITING} suggestions already wait for the analyst")
    return db.add_suggestion(case_id, claim, wanted, printable(source, 80))

"""A harmless case to learn DeadDuck with. It goes through the same checks as every other file.

Everything in it is invented. ``source`` holds it in readable form and is not part of the installed
program.
"""

from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from deadduck.core.model import Case

if TYPE_CHECKING:
    from deadduck.core.workspace import Workspace

MESSAGE = Path(__file__).with_name("practice-case.eml")
TITLE = "Practice case"
# When the message changes, add its new hash and keep the old ones, for the cases that exist.
KNOWN = frozenset({"aeeec57a679e60962213ed9336272b3cfac9e8910f41c13de62aabd203f30872"})
NOTE = (
    "This is DeadDuck's practice case. Everything in it is invented, so do not put its addresses"
    " or hashes on a block list. It says nothing about how much malware DeadDuck finds."
)


def note(files: Iterable[dict[str, Any]]) -> str:
    """What to say beside a case with these files. Nothing if one came from somebody else."""
    first = {file["sha256"] for file in files if any(not p["parent"] for p in file["found"])}
    return NOTE if first and first <= KNOWN else ""


def find(workspace: "Workspace", among: Iterable[int] | None = None) -> Case | None:
    """The practice case that is there already, among these cases or among all."""
    numbers = {number for known in KNOWN for number in workspace.db.cases_with(known)}
    if among is not None:
        numbers &= set(among)
    for number in sorted(numbers, reverse=True):
        first = {a.artefact for a in workspace.db.appearances(number) if a.parent is None}
        if first <= KNOWN:
            return workspace.db.case(number)
    return None


def start(workspace: "Workspace", among: Iterable[int] | None = None) -> tuple[Case, bool]:
    """The practice case, and whether it is a new one. The checks are still to be run."""
    if case := find(workspace, among):
        return case, False
    with MESSAGE.open("rb") as file:
        return workspace.open_case([(MESSAGE.name, file)], TITLE), True

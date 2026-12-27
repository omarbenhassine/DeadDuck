"""Finds earlier cases that have something in common with a case, and says what."""

import re
from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from deadduck.core.database import Database
from deadduck.core.model import Case

MAX_FILES = 300  # of one case that are compared with every other file
MAX_CASES = 50
SMALLEST = 1024  # bytes; the fingerprints of smaller files are too often close by chance
CLOSE, NEAR = 30, 70  # differences between two TLSH fingerprints
# Indicators that lead to somebody. A path or a Windows setting is often the same by chance.
TELLING = ("url", "domain", "ip", "email", "network-path", "computer")
BEHAVIOUR = ("mutex", "service")  # names that a sample gave to things while it ran
FEW_CAPABILITIES = 8
SAME_CAPABILITIES = 0.7  # of all that either of the two files has


class Strength(StrEnum):
    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"


ORDER = list(Strength)


@dataclass(frozen=True)
class Link:
    """One thing that two cases have in common."""

    kind: str  # "same-file", "similar-file", a kind of indicator, or a kind of trait
    value: str
    strength: Strength
    file: str = ""
    other_file: str = ""


@dataclass
class Relation:
    case: int
    links: list[Link] = field(default_factory=list)

    @property
    def strength(self) -> Strength:
        counts = dict.fromkeys(ORDER, 0)
        for link in self.links:
            counts[link.strength] += link.kind not in BEHAVIOUR
        # Two programs that use the same library can share several of these names.
        counts[Strength.MODERATE] += any(link.kind in BEHAVIOUR for link in self.links)
        if counts[Strength.STRONG] or counts[Strength.MODERATE] >= 2:
            return Strength.STRONG
        return Strength.MODERATE if counts[Strength.MODERATE] else Strength.WEAK


def related(db: Database, case: Case, among: Collection[int] | None = None) -> list[Relation]:
    """Other cases with something in common, the closest first.

    ``among`` are the only ones to look at, or None for all.
    """
    relations: dict[int, Relation] = {}
    total = len(db.cases()) if among is None else len(among)

    def note(groups: dict[Any, dict[int, Link]]) -> None:
        for every in groups.values():
            cases = {n: link for n, link in every.items() if among is None or n in among}
            # What turns up everywhere, such as a common library, connects nothing.
            if len(cases) > 5 and len(cases) > 0.2 * total:
                continue
            for number, link in cases.items():
                relations.setdefault(number, Relation(number)).links.append(link)

    note(_same_files(db, case))
    note(_same_traits(db, case))
    note(_same_indicators(db, case))
    known = {(number, link.file) for number, r in relations.items() for link in r.links}
    note(_similar_files(db, case, known))
    note(_same_capabilities(db, case))
    for relation in relations.values():
        relation.links.sort(key=lambda link: (ORDER.index(link.strength), link.kind, link.value))

    def closeness(relation: Relation) -> tuple[int, int, int]:
        return ORDER.index(relation.strength), -len(relation.links), -relation.case

    return sorted(relations.values(), key=closeness)[:MAX_CASES]


def _same_files(db: Database, case: Case) -> dict[Any, dict[int, Link]]:
    groups: dict[Any, dict[int, Link]] = defaultdict(dict)
    for sha256, size, other in db.shared_files(case.id):
        strength = Strength.STRONG if size >= SMALLEST else Strength.MODERATE
        if size >= 16:
            groups[sha256][other] = Link("same-file", sha256, strength, sha256, sha256)
    return groups


def _same_traits(db: Database, case: Case) -> dict[Any, dict[int, Link]]:
    levels = {
        "import-hash": Strength.MODERATE,
        "debug-path": Strength.STRONG,
        "module-id": Strength.STRONG,
        "signer": Strength.WEAK,
        "mutex": Strength.MODERATE,
        "service": Strength.MODERATE,
    }
    groups: dict[Any, dict[int, Link]] = defaultdict(dict)
    for kind, value, mine, theirs, other in db.shared_traits(case.id, tuple(levels)):
        if mine != theirs:
            groups[kind, value][other] = Link(kind, value, levels[kind], mine, theirs)
    return groups


def _same_indicators(db: Database, case: Case) -> dict[Any, dict[int, Link]]:
    groups: dict[Any, dict[int, Link]] = defaultdict(dict)
    for kind, value, mine, theirs, other in db.shared_indicators(case.id, TELLING):
        if mine != theirs:  # The same file has the same ones, and is listed itself.
            groups[kind, value][other] = Link(kind, value, Strength.MODERATE, mine, theirs)
    return groups


def _similar_files(
    db: Database, case: Case, known: set[tuple[int, str]]
) -> dict[Any, dict[int, Link]]:
    mine: list[tuple[str, bytes, str | None, int]] = []
    others: list[tuple[str, bytes, str | None, int]] = []
    for sha256, value, size, kind, number in db.fingerprints("tlsh"):
        if size >= SMALLEST and (code := fingerprint(value)):
            entry = (sha256, code, kind, number)
            (mine if number == case.id else others).append(entry)
    groups: dict[Any, dict[int, Link]] = defaultdict(dict)
    best: dict[tuple[str, int], int] = {}
    for sha256, code, kind, _ in mine[:MAX_FILES]:
        for other, other_code, other_kind, number in others:
            if kind != other_kind or sha256 == other or (number, sha256) in known:
                continue
            apart = distance(code, other_code, NEAR)
            if apart > min(NEAR, best.get((sha256, number), NEAR)):
                continue
            best[sha256, number] = apart
            strength = Strength.STRONG if apart <= CLOSE else Strength.MODERATE
            groups[sha256][number] = Link("similar-file", str(apart), strength, sha256, other)
    return groups


def _same_capabilities(db: Database, case: Case) -> dict[Any, dict[int, Link]]:
    files: dict[tuple[str, int], set[str]] = defaultdict(set)
    for sha256, value, _, _, number in db.fingerprints("capability"):
        files[sha256, number].add(value)
    groups: dict[Any, dict[int, Link]] = defaultdict(dict)
    for (sha256, number), able in files.items():
        if number != case.id or len(able) < FEW_CAPABILITIES:
            continue
        for (other, other_number), theirs in files.items():
            if other_number == case.id or other == sha256:
                continue
            shared = len(able & theirs)
            share = shared / len(able | theirs)
            if shared >= FEW_CAPABILITIES and share >= SAME_CAPABILITIES:
                value = f"{shared} of {len(able | theirs)}"
                link = Link("capability", value, Strength.MODERATE, sha256, other)
                groups[sha256][other_number] = link
    return groups


# TLSH: how different two fingerprints are. 0 is the same, and below 30 is nearly the same.


def fingerprint(value: str) -> bytes | None:
    """The 35 bytes of a TLSH value, or None if it is not one."""
    if not re.fullmatch(r"T1[0-9A-Fa-f]{70}", value):
        return None
    return bytes.fromhex(value[2:])


def _parts_apart(one: int, two: int) -> int:
    """The difference of two bytes that hold four numbers from 0 to 3 each."""
    steps = [abs((one >> shift & 3) - (two >> shift & 3)) for shift in (0, 2, 4, 6)]
    return sum(6 if step == 3 else step for step in steps)


APART = [bytes(_parts_apart(one, two) for two in range(256)) for one in range(256)]


def _around(one: int, two: int, size: int) -> int:
    """The difference of two numbers on a circle."""
    return min((one - two) % size, (two - one) % size)


def distance(one: bytes, two: bytes, limit: int = 10_000) -> int:
    """How different two fingerprints are, or some number above ``limit``."""
    length = _around(_swapped(one[1]), _swapped(two[1]), 256)
    apart = length if length <= 1 else length * 12
    for shift in (0, 4):
        ratio = _around(one[2] >> shift & 15, two[2] >> shift & 15, 16)
        apart += ratio if ratio <= 1 else (ratio - 1) * 12
    apart += one[0] != two[0]
    if apart > limit:
        return apart
    return apart + sum(APART[a][b] for a, b in zip(one[3:], two[3:], strict=True))


def _swapped(byte: int) -> int:
    return (byte & 15) << 4 | byte >> 4


def describe(db: Database, relations: Iterable[Relation]) -> list[dict[str, Any]]:
    """Relations as plain data. Texts in it come from samples."""
    found = []
    for relation in relations:
        case = db.case(relation.case)
        if case is None:
            continue
        verdicts = db.verdicts(case.id)
        found.append(
            {
                "case": case.id,
                "title": case.title,
                "created": case.created.isoformat(),
                "to_check": len(verdicts[-1].reasons_for) if verdicts else None,
                "strength": relation.strength.value,
                "links": [
                    {
                        "kind": link.kind,
                        "value": link.value,
                        "strength": link.strength.value,
                        "file": link.file,
                        "other_file": link.other_file,
                    }
                    for link in relation.links
                ],
            }
        )
    return found

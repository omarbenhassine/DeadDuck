"""Drafts Sigma rules from what a sample did while it ran, as recorded by a sandbox.

Only events behind a finding are used, because most of what a program does is ordinary. Each rule
is tried on the events of cases that the analyst calls harmless, and parts that match are left out.
The result is a draft: a person decides.
"""

import json
import re
import uuid
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from deadduck.core.model import (
    Event,
    EventKind,
    EvidenceKind,
    Finding,
    Origin,
    Run,
    Severity,
    now,
)

SHORTEST = 6  # letters in a part of a value
LONGEST = 200
MOST = 30  # selections in one rule
NAMESPACE = uuid.UUID("5b0e0e55-6f0d-4b8e-9b57-6f1a4ad3b1f4")
LEVELS = {Severity.INFO: "informational"}
LINUX = ("tracee",)  # plugins that read recordings of Linux
CATEGORIES = {
    "process_creation": "Command lines",
    "registry_set": "Registry values",
    "file_event": "Files written",
    "dns_query": "Names looked up",
}
# Everything up to here differs from one computer to the next.
PERSONAL = re.compile(
    r"[a-z]:\\users\\[^\\]+|[a-z]:\\documents and settings\\[^\\]+|/home/[^/ ]+"
    r"|\bS-1-5-21(?:-\d+){4}(?:_classes)?",
    re.I,
)
HIVE = re.compile(r"^(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\", re.I)
FIRST_WORD = re.compile(r'^\s*(?:"[^"]*"|\S+)\s*')


@dataclass(frozen=True)
class Test:
    """One line of a selection: a field that must hold every one of these parts."""

    field: str
    how: str  # "contains" or "endswith"
    parts: tuple[str, ...]

    def matches(self, seen: dict[str, str]) -> bool:
        value = seen.get(self.field, "").lower()
        if self.how == "endswith":
            return all(value.endswith(part.lower()) for part in self.parts)
        return all(part.lower() in value for part in self.parts)


@dataclass(frozen=True)
class Selection:
    tests: tuple[Test, ...]

    def matches(self, seen: dict[str, str]) -> bool:
        return all(test.matches(seen) for test in self.tests)


@dataclass
class _Group:
    selections: dict[Selection, None] = field(default_factory=dict)
    attack: set[str] = field(default_factory=set)
    severity: Severity = Severity.LOW


@dataclass(frozen=True)
class SigmaDraft:
    rules: tuple[str, ...]
    events: int  # how many harmless events they were tried on
    dropped: int  # selections that harmless events match too

    @property
    def caution(self) -> str:
        return "" if self.events else "not tried on the activity of a harmless program"


def system_of(run: Run) -> str:
    return "linux" if run.plugin in LINUX else "windows"


def record(event: Event) -> tuple[str, dict[str, str]] | None:
    """The event as Sigma names it: its category, and its fields."""
    match event.kind, event.action:
        case EventKind.PROCESS, "start":
            image = event.detail.get("image") or event.detail.get("name", "")
            return "process_creation", {"Image": image, "CommandLine": event.target}
        case EventKind.REGISTRY, "write":
            return "registry_set", {"TargetObject": event.target}
        case EventKind.FILE, "write" | "copy" | "move":
            return "file_event", {"TargetFilename": event.target}
        case EventKind.NETWORK, "look-up":
            return "dns_query", {"QueryName": event.target}
    return None


def parts(value: str) -> tuple[str, ...]:
    """The value without what belongs to one computer, such as the name of its user."""
    pieces = (piece.strip()[:LONGEST].strip() for piece in PERSONAL.split(value))
    return tuple(piece for piece in pieces if len(piece) >= SHORTEST and piece.isprintable())


def last_part(value: str, start: int = 0) -> tuple[str, ...]:
    """What follows the part that belongs to one computer, if the whole of it can be used."""
    end = max((m.end() for m in PERSONAL.finditer(value)), default=start)
    piece = value[end:]
    fits = SHORTEST <= len(piece) <= LONGEST and piece.isprintable() and piece == piece.strip()
    return (piece,) if fits else ()


def select(category: str, seen: dict[str, str]) -> Selection | None:
    """What to look for, or None if the event is too ordinary to look for."""
    if category == "process_creation":
        name = re.split(r"[\\/]", seen["Image"])[-1]
        asked = FIRST_WORD.sub("", seen["CommandLine"], count=1)
        words = parts(asked)
        if not name or not name.isprintable() or not words:
            return None
        slash = "\\" if "\\" in seen["Image"] or "/" not in seen["Image"] else "/"
        image = Test("Image", "endswith", (slash + name[:LONGEST],))
        return Selection((image, Test("CommandLine", "contains", words)))
    if category == "registry_set":
        key = seen["TargetObject"]
        hive = HIVE.match(key)
        found = last_part(key, hive.end() - 1 if hive else 0)
        return Selection((Test("TargetObject", "endswith", found),)) if found else None
    if category == "file_event":
        found = last_part(seen["TargetFilename"])
        return Selection((Test("TargetFilename", "endswith", found),)) if found else None
    name = seen["QueryName"].lower().rstrip(".")
    if not re.fullmatch(r"(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}", name):
        return None
    return Selection((Test("QueryName", "endswith", (name,)),))


def cited(run: Run) -> Iterator[tuple[Event, Finding]]:
    """The events that a finding points to. What only an AI says is not used."""
    events = {event.number: event for event in run.events}
    for finding in run.findings:
        if finding.reassuring or finding.origin is Origin.AI:
            continue
        for place in finding.evidence:
            if place.kind is EvidenceKind.EVENT and place.start in events:
                yield events[place.start], finding


def draft(runs: Iterable[Run], harmless: Iterable[Run], title: str) -> SigmaDraft:
    """One rule for each kind of event on each system. ``title`` must be safe to show."""
    groups: dict[tuple[str, str], _Group] = {}
    for run in runs:
        for event, finding in cited(run):
            if (seen := record(event)) and (chosen := select(*seen)):
                group = groups.setdefault((system_of(run), seen[0]), _Group())
                group.selections[chosen] = None
                group.attack.update(finding.attack)
                group.severity = max(group.severity, finding.severity, key=list(Severity).index)
    tried = 0
    ordinary: set[tuple[tuple[str, str], Selection]] = set()
    for run in harmless:
        for event in run.events:
            if not (seen := record(event)):
                continue
            tried += 1
            key = (system_of(run), seen[0])
            if key in groups:
                ordinary |= {(key, s) for s in groups[key].selections if s.matches(seen[1])}
    rules = []
    for key, group in sorted(groups.items()):
        left = [s for s in group.selections if (key, s) not in ordinary]
        if left:
            rules.append(write(title, key, left[:MOST], group, tried))
    return SigmaDraft(tuple(rules), tried, len(ordinary))


def escaped(part: str) -> str:
    """Plain text for Sigma, where a star, a question mark and some backslashes have a meaning."""
    return re.sub(r"\\(?=[\\*?]|$)|[*?]", lambda m: "\\" + m.group(), part)


def scalar(text: str) -> str:
    """Text for YAML. It holds printable signs only, so single quotes are enough."""
    if not text.isprintable():
        raise ValueError("this text cannot go into a rule")
    return "'" + text.replace("'", "''") + "'"


def write(
    title: str, key: tuple[str, str], chosen: Sequence[Selection], group: _Group, tried: int
) -> str:
    system, category = key
    names = [f"selection_{number}" for number in range(1, len(chosen) + 1)]
    known = json.dumps([title, key, [repr(selection) for selection in chosen]])
    against = f"tried on {tried} harmless events" if tried else "not tried on harmless activity"
    lines = [
        f"title: {scalar(f'{CATEGORIES[category]} in {title}'[:100])}",
        f"id: {uuid.uuid5(NAMESPACE, known)}",
        "status: experimental",
        f"description: {scalar(f'Draft by DeadDuck, {against}. Read it before you use it.')}",
        "author: DeadDuck",
        f"date: {now():%Y-%m-%d}",
    ]
    if group.attack:
        lines += ["tags:", *(f"    - attack.{name.lower()}" for name in sorted(group.attack))]
    lines += ["logsource:", f"    category: {category}", f"    product: {system}", "detection:"]
    for name, selection in zip(names, chosen, strict=True):
        lines.append(f"    {name}:")
        for test in selection.tests:
            every = "|all" if len(test.parts) > 1 else ""
            lines.append(f"        {test.field}|{test.how}{every}:")
            lines += [f"            - {scalar(escaped(part))}" for part in test.parts]
    lines += [
        f"    condition: {'1 of selection_*' if len(names) > 1 else names[0]}",
        "falsepositives:",
        "    - Unknown",
        f"level: {LEVELS.get(group.severity, group.severity.value)}",
        "",
    ]
    return "\n".join(lines)

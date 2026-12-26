"""The records DeadDuck keeps. Every finding must point to evidence that can be opened."""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SHA256 = re.compile(r"[0-9a-f]{64}")


def now() -> datetime:
    return datetime.now(UTC)


def check_sha256(value: str) -> None:
    if not SHA256.fullmatch(value):
        raise ValueError("expected a SHA-256 in lowercase hexadecimal")


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Origin(StrEnum):
    """Who made a claim."""

    TOOL = "tool"
    RULE = "rule"
    AI = "ai"
    ANALYST = "analyst"


class EvidenceKind(StrEnum):
    """What ``Evidence.start`` counts."""

    OFFSET = "offset"  # bytes from the start of the artefact
    FUNCTION = "function"  # virtual address
    EVENT = "event"  # number of an event in the run that made the finding
    LINE = "line"  # line number, counted from 1


class EventKind(StrEnum):
    """What a sample touched while it ran."""

    PROCESS = "process"
    FILE = "file"
    REGISTRY = "registry"
    NETWORK = "network"
    SYSTEM = "system"  # services, tasks, mutexes and other parts of the operating system


class How(StrEnum):
    """How a child artefact was obtained from its parent."""

    EXTRACTED = "extracted"
    DECODED = "decoded"
    DROPPED = "dropped"
    DOWNLOADED = "downloaded"
    UNPACKED = "unpacked"
    DECOMPILED = "decompiled"  # another way to read the same program, and nothing new
    REPORTED = "reported"  # what a sandbox recorded about it


class Outcome(StrEnum):
    OK = "ok"
    INCOMPLETE = "incomplete"  # it ran, but could not see everything
    FAILED = "failed"
    TIMED_OUT = "timed-out"
    SKIPPED = "skipped"


class Result(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    NO_THREAT_FOUND = "no-threat-found"  # never "clean" or "safe"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Case:
    id: int
    title: str
    created: datetime


@dataclass(frozen=True)
class Artefact:
    """A file or memory capture. The same bytes are one artefact in every case."""

    sha256: str
    size: int
    type: str | None = None  # filled in by identification, in an isolated worker

    def __post_init__(self) -> None:
        check_sha256(self.sha256)
        if self.size < 0:
            raise ValueError("size cannot be negative")


@dataclass(frozen=True)
class Appearance:
    """One place where an artefact turned up in a case. The top file has no parent."""

    artefact: str
    name: str  # as the sample gave it: hostile text, never a path to use
    parent: str | None = None
    how: How | None = None

    def __post_init__(self) -> None:
        check_sha256(self.artefact)
        if (self.parent is None) != (self.how is None):
            raise ValueError("parent and how must be given together")


@dataclass(frozen=True)
class Child:
    """A file that a plugin took out of another one."""

    artefact: Artefact
    name: str  # hostile text, never a path to use
    how: How


@dataclass(frozen=True)
class Evidence:
    artefact: str
    kind: EvidenceKind
    start: int
    length: int | None = None

    def __post_init__(self) -> None:
        check_sha256(self.artefact)
        if self.start < (1 if self.kind is EvidenceKind.LINE else 0):
            raise ValueError("evidence position is out of range")
        if (self.length is None) == (self.kind is EvidenceKind.OFFSET):
            raise ValueError("offset evidence, and only offset evidence, needs a length")
        if self.length is not None and self.length < 1:
            raise ValueError("evidence length must be positive")


@dataclass(frozen=True)
class Finding:
    claim: str
    severity: Severity
    confidence: Confidence
    evidence: tuple[Evidence, ...]
    origin: Origin = Origin.TOOL
    attack: tuple[str, ...] = ()  # MITRE ATT&CK technique IDs
    reassuring: bool = False  # speaks against the file being malicious
    id: int | None = None  # set when saved

    def __post_init__(self) -> None:
        if not self.claim.strip():
            raise ValueError("a finding needs a claim")
        if not self.evidence:
            raise ValueError("a finding needs evidence")
        if self.reassuring and self.severity is not Severity.INFO:
            raise ValueError("a reassuring finding must have severity info")


@dataclass(frozen=True)
class Indicator:
    kind: str  # such as "domain", "url", "ip", "path" or "registry-key"
    value: str
    context: str


@dataclass(frozen=True)
class Event:
    """One thing a sample did. Processes are numbered within the run, as systems reuse their IDs."""

    number: int
    kind: EventKind
    action: str  # such as "start", "write" or "connect"
    target: str  # command, path, key or address: hostile text
    time: int | None = None  # milliseconds since the sample started
    process: int | None = None  # who did it; for a process that starts, its own number
    parent: int | None = None  # only for a process that starts
    detail: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        numbers = (self.number, self.time, self.process, self.parent)
        if any(value is not None and value < 0 for value in numbers):
            raise ValueError("an event has a negative number")
        starts = self.kind is EventKind.PROCESS and self.action == "start"
        if starts and self.process is None:
            raise ValueError("a process that starts needs a number")
        if self.parent is not None and (not starts or self.parent == self.process):
            raise ValueError("only a process that starts has a parent, and never itself")


@dataclass(frozen=True)
class Run:
    """One plugin run on one artefact, with everything needed to repeat it."""

    artefact: str
    plugin: str
    plugin_version: str
    settings: str  # canonical JSON, including tool and rule versions
    outcome: Outcome
    seconds: float
    message: str = ""
    findings: tuple[Finding, ...] = ()
    indicators: tuple[Indicator, ...] = ()
    facts: dict[str, Any] = field(default_factory=dict)  # such as sections or hashes
    events: tuple[Event, ...] = ()
    started: datetime = field(default_factory=now)
    id: int | None = None  # set when saved

    def __post_init__(self) -> None:
        check_sha256(self.artefact)
        if self.outcome not in (Outcome.OK, Outcome.INCOMPLETE) and self.findings:
            raise ValueError("a run that did not finish cannot have findings")


class JobState(StrEnum):
    WAITING = "waiting"
    RUNNING = "running"
    HELD = "held"  # a case limit was reached; it runs if the analyst raises the limit
    DONE = "done"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class Job:
    """One plugin, with exact settings, to run on one artefact of a case."""

    case_id: int
    artefact: str
    plugin: str
    plugin_version: str
    settings: str
    state: JobState = JobState.WAITING
    reason: str = ""
    attempts: int = 0
    run_id: int | None = None
    id: int | None = None  # set when saved


@dataclass(frozen=True)
class Notes:
    """What the analyst wants in the report of a case."""

    text: str = ""
    left_out: tuple[int, ...] = ()  # numbers of findings


@dataclass(frozen=True)
class Step:
    """Something that happened to a request."""

    name: str  # "asked", "approved", "refused" or "used"
    who: str
    at: datetime


@dataclass(frozen=True)
class Request:
    """A risky action that somebody asked for."""

    id: int
    case_id: int
    artefact: str
    action: str
    plan: dict[str, str]  # everything the analyst has to know to decide
    steps: tuple[Step, ...]


class Answer(StrEnum):
    """What the analyst said to a suggestion."""

    WAITING = "waiting"
    ACCEPTED = "accepted"
    DISMISSED = "dismissed"


@dataclass(frozen=True)
class Suggestion:
    """What an AI claims. It is no finding, and never counts in a verdict."""

    id: int
    case_id: int
    claim: str
    cites: tuple[str, ...]  # see deadduck.core.suggest
    source: str
    created: datetime
    state: Answer = Answer.WAITING
    decided_by: str = ""


class Role(StrEnum):
    """What somebody may be to a team at most. The rights for each case come on top of this."""

    ANALYST = "analyst"
    READER = "reader"  # opens no cases, and only ever reads


class Access(StrEnum):
    """What somebody may do with a case."""

    READER = "reader"
    EDITOR = "editor"  # also starts checks, judges, writes notes and takes samples out
    OWNER = "owner"  # also shares and deletes the case

    def covers(self, wanted: "Access") -> bool:
        order = list(Access)
        return order.index(self) >= order.index(wanted)


@dataclass(frozen=True)
class User:
    id: int
    name: str
    role: Role
    active: bool
    created: datetime
    password: str = field(repr=False)  # a slow hash, or empty until one is chosen


class PassKind(StrEnum):
    SESSION = "session"
    CODE = "code"  # to choose a password with


@dataclass(frozen=True)
class Pass:
    user: User
    created: datetime
    used: datetime


@dataclass(frozen=True)
class Entry:
    """A line in the journal of a team."""

    at: datetime
    who: str
    what: str
    case_id: int | None = None


class DetonationState(StrEnum):
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


@dataclass(frozen=True)
class Detonation:
    """A file that was sent to a sandbox."""

    request_id: int
    case_id: int
    artefact: str
    tasks: tuple[int, ...]  # the sandbox's own numbers
    plan: dict[str, str]
    state: DetonationState = DetonationState.RUNNING
    message: str = ""


@dataclass(frozen=True)
class Verdict:
    result: Result
    confidence: Confidence
    rules_version: str
    reasons_for: tuple[int, ...] = ()  # finding IDs
    reasons_against: tuple[int, ...] = ()
    not_checked: tuple[str, ...] = ()
    created: datetime = field(default_factory=now)

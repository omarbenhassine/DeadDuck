"""Turns the findings of a case into one verdict that can be explained.

The rules are few and fixed, so an analyst can check them by hand:

- Findings with the same root cause count once: they describe the same technique, or the same place.
- **Malicious** needs one conclusive reason, or three strong ones.
- **Suspicious** needs one strong reason, or two moderate ones.
- **No threat found** needs every check that applies to have run to the end.
- **Unknown** is everything else.

Reassuring findings are listed, but never lower the verdict: malware can carry a stolen signature.
Neither do gaps, so a file cannot hide a bad sign by breaking a tool.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from fnmatch import fnmatchcase

from deadduck.core.database import Database
from deadduck.core.model import (
    Appearance,
    Confidence,
    EvidenceKind,
    Finding,
    How,
    Job,
    JobState,
    Origin,
    Outcome,
    Result,
    Run,
    Severity,
    Verdict,
)
from deadduck.core.plugin import Manifest
from deadduck.core.text import printable

RULES_VERSION = "1"
MANY_STRONG = 3
# Every script "uses an interpreter", so sharing only that does not make two findings one.
TOO_BROAD = {"T1059"}
FOREIGN = "a report about a file that is not in this case, so its findings do not count"
MAX_GAPS = 50
MAX_CLAIMS = 300  # different claims to compare with each other
MAX_PLACES = 10  # pieces of evidence to compare for each
# For these, knowing the type and matching rules is all there is to do.
PLAIN_KINDS = (
    *("text/plain", "text/csv", "text/ini", "text/json", "text/yaml", "text/markdown"),
    *("image/*", "audio/*", "video/*"),
    "data/pem",  # certificates and signatures as text
)


class Strength(IntEnum):
    NONE = 0
    WEAK = 1
    MODERATE = 2
    STRONG = 3  # rarely seen in ordinary files, or clearly there but less serious
    CONCLUSIVE = 4


_HIGH, _MEDIUM, _LOW = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW
STRENGTH = {
    (Severity.HIGH, _HIGH): Strength.CONCLUSIVE,
    (Severity.HIGH, _MEDIUM): Strength.STRONG,
    (Severity.HIGH, _LOW): Strength.MODERATE,
    (Severity.MEDIUM, _HIGH): Strength.STRONG,
    (Severity.MEDIUM, _MEDIUM): Strength.MODERATE,
    (Severity.MEDIUM, _LOW): Strength.WEAK,
    (Severity.LOW, _HIGH): Strength.WEAK,
    (Severity.LOW, _MEDIUM): Strength.WEAK,
    (Severity.LOW, _LOW): Strength.WEAK,
}


class Next(StrEnum):
    """What would help most now."""

    PASSWORD = "password"  # noqa: S105 - give the password of an archive
    CONTINUE = "continue"  # finish the checks that have not run
    READ = "read"  # look at the strongest reason
    LIMITS = "limits"  # raise the case limits
    RETRY = "retry"  # a check failed
    MANUAL = "manual"  # no check exists for this kind of file
    NONE = "none"


@dataclass(frozen=True)
class Gap:
    """Something that was not seen."""

    artefact: str
    reason: str
    advice: Next


@dataclass(frozen=True)
class Assessment:
    verdict: Verdict
    advice: Next


def strength(finding: Finding) -> Strength:
    if finding.origin is Origin.AI:
        return Strength.NONE  # a suggestion, until the analyst takes it over
    return STRENGTH.get((finding.severity, finding.confidence), Strength.NONE)


def same_place(one: Finding, other: Finding) -> bool:
    """Whether evidence of both is the same event, or at least half the same bytes."""
    for a in one.evidence[:MAX_PLACES]:
        for b in other.evidence[:MAX_PLACES]:
            if a.kind is EvidenceKind.EVENT and a == b:
                return True
            if a.artefact != b.artefact or not a.length or not b.length:
                continue
            shared = min(a.start + a.length, b.start + b.length) - max(a.start, b.start)
            if shared * 2 >= max(a.length, b.length):
                return True
    return False


def root_causes(findings: Iterable[Finding]) -> list[Finding]:
    """The strongest finding of each root cause, strongest first."""
    ordered = sorted(findings, key=lambda finding: (-strength(finding), finding.id or 0))
    by_claim: dict[str, list[Finding]] = {}
    for finding in ordered:
        by_claim.setdefault(finding.claim, []).append(finding)
    groups: list[list[Finding]] = []
    # A hostile file may cause thousands of claims. The strongest ones decide.
    for same in list(by_claim.values())[:MAX_CLAIMS]:
        related = [group for group in groups if any(_related(same[0], other) for other in group)]
        merged = [finding for group in related for finding in group] + [same[0]]
        groups = [group for group in groups if group not in related] + [merged]
    causes = [min(group, key=ordered.index) for group in groups]
    return sorted(causes, key=ordered.index)


def _related(one: Finding, other: Finding) -> bool:
    # T1027.002 and T1027.007 are both ways to hide code, so only the main number counts.
    mine, theirs = ({name.partition(".")[0] for name in f.attack} - TOO_BROAD for f in (one, other))
    return bool(mine & theirs) or same_place(one, other)


def judge(findings: Sequence[Finding], gaps: Sequence[str]) -> Verdict:
    """The verdict for these findings, when ``gaps`` were not checked."""
    reasons = root_causes(f for f in findings if strength(f) >= Strength.MODERATE)
    top = strength(reasons[0]) if reasons else Strength.NONE
    serious = [f for f in reasons if f.severity is Severity.HIGH and strength(f) >= Strength.STRONG]
    if top is Strength.CONCLUSIVE:
        result, confidence = Result.MALICIOUS, Confidence.HIGH
    elif len(serious) >= MANY_STRONG:
        result, confidence = Result.MALICIOUS, Confidence.MEDIUM
    elif top is Strength.STRONG or len(reasons) >= 2:
        sure = top is Strength.STRONG and len(reasons) >= 2
        result, confidence = Result.SUSPICIOUS, Confidence.MEDIUM if sure else Confidence.LOW
    elif gaps:
        result, confidence = Result.UNKNOWN, Confidence.LOW
    else:
        # Never high: static checks cannot prove that a file is harmless.
        result = Result.NO_THREAT_FOUND
        confidence = Confidence.LOW if reasons else Confidence.MEDIUM
    return Verdict(
        result=result,
        confidence=confidence,
        rules_version=RULES_VERSION,
        reasons_for=tuple(f.id for f in reasons if f.id is not None),
        reasons_against=tuple(f.id for f in findings if f.reassuring and f.id is not None),
        not_checked=tuple(gaps),
    )


def assess(db: Database, case_id: int, plugins: Iterable[Manifest]) -> Assessment:
    """Judge everything known about a case so far. This does not save the verdict."""
    known = {plugin.name: plugin for plugin in plugins}
    on_request = {plugin.name for plugin in known.values() if plugin.on_request}
    latest = [job for job in latest_jobs(db, case_id) if job.plugin not in on_request]
    names: dict[str, str] = {}
    for appearance in db.appearances(case_id):
        names.setdefault(appearance.artefact, _name(appearance))
    runs = {job: db.run(job.run_id) for job in latest if job.run_id is not None}
    gaps = [gap for job in latest if (gap := _gap(job, runs.get(job), known.get(job.plugin)))]
    derived = db.files_only(case_id, How.DECOMPILED)
    others = {sha256: name for sha256, name in names.items() if sha256 not in derived}
    gaps += _without_checks(db, others, known.values(), latest)
    # What a sandbox saw another file do says nothing about the files of this case.
    foreign = {run.artefact for run in runs.values() if _about(run) not in names}
    gaps += [Gap(sha256, FOREIGN, Next.NONE) for sha256 in names if sha256 in foreign]
    findings = [f for run in runs.values() if run.artefact not in foreign for f in run.findings]
    unseen = _describe(gaps, names) if names else ["there is no file in this case"]
    verdict = judge(findings, unseen)
    return Assessment(verdict, _advice(verdict, gaps))


def latest_jobs(db: Database, case_id: int) -> list[Job]:
    """The newest job of each plugin on each file.

    A plugin that runs again, for example with a password, replaces its earlier result.
    """
    return list({(job.artefact, job.plugin): job for job in db.jobs(case_id)}.values())


def _about(run: Run) -> str:
    """The file that a run says something about: its own, unless that one is a report."""
    other = run.facts.get("report_on")
    return other if isinstance(other, str) else run.artefact


def _name(appearance: Appearance) -> str:
    return printable(appearance.name.replace("\\", "/").rpartition("/")[2] or appearance.name, 80)


def _gap(job: Job, run: Run | None, plugin: Manifest | None) -> Gap | None:
    """What this job leaves unseen, if anything."""
    if run is None:
        reasons = {
            JobState.HELD: (job.reason, Next.LIMITS),
            JobState.CANCELLED: ("stopped by the analyst", Next.CONTINUE),
        }
        reason, advice = reasons.get(
            job.state,
            ("a slower check" if plugin and plugin.slow else "not finished", Next.CONTINUE),
        )
        return Gap(job.artefact, f"{job.plugin} has not run ({reason})", advice)
    message = printable(run.message, 300)
    if run.outcome is Outcome.OK:
        return None
    if run.outcome is Outcome.INCOMPLETE:
        advice = Next.PASSWORD if "password-protected" in message else Next.NONE
        return Gap(job.artefact, f"{job.plugin} saw only a part: {message}", advice)
    word = {Outcome.TIMED_OUT: "ran out of time", Outcome.SKIPPED: "was skipped"}
    how = word.get(run.outcome, "failed")
    return Gap(job.artefact, f"{job.plugin} {how}: {message}", Next.RETRY)


def _without_checks(
    db: Database, names: Mapping[str, str], plugins: Iterable[Manifest], jobs: Iterable[Job]
) -> list[Gap]:
    """Files whose type is known, but which only general plugins can look at."""
    detailed = [plugin for plugin in plugins if "*" not in plugin.accepts and not plugin.on_request]
    planned = {job.artefact for job in jobs}
    gaps = []
    for sha256 in names:
        artefact = db.artefact(sha256)
        if artefact is None or artefact.size == 0:
            continue
        kind = artefact.type
        if kind is None:
            if sha256 not in planned:
                gaps.append(Gap(sha256, "nothing has run on it", Next.CONTINUE))
        elif not any(plugin.accepts_type(kind) for plugin in detailed) and not any(
            fnmatchcase(kind, pattern) for pattern in PLAIN_KINDS
        ):
            reason = f"no detailed check exists for this kind of file ({kind})"
            gaps.append(Gap(sha256, reason, Next.MANUAL))
    return gaps


def _describe(gaps: Iterable[Gap], names: Mapping[str, str]) -> list[str]:
    """One line for each reason, however many files it concerns."""
    files: dict[str, list[str]] = {}
    for gap in gaps:
        files.setdefault(gap.reason, []).append(names.get(gap.artefact, gap.artefact[:12]))
    lines = [
        f"{found[0]}: {reason}" if len(found) == 1 else f"{len(found)} files: {reason}"
        for reason, found in files.items()
    ]
    if len(lines) > MAX_GAPS:
        lines[MAX_GAPS - 1 :] = [f"and {len(lines) - MAX_GAPS + 1} more reasons"]
    return lines


def _advice(verdict: Verdict, gaps: Sequence[Gap]) -> Next:
    wanted = {gap.advice for gap in gaps}
    # What an archive hides, or a check has yet to say, can change everything.
    for advice in (Next.PASSWORD, Next.CONTINUE):
        if advice in wanted and verdict.result is not Result.MALICIOUS:
            return advice
    if verdict.reasons_for:
        return Next.READ
    return next((a for a in (Next.LIMITS, Next.RETRY, Next.MANUAL) if a in wanted), Next.NONE)

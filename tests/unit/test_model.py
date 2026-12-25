import pytest

from deadduck.core.model import (
    Appearance,
    Artefact,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Outcome,
    Run,
    Severity,
)

A = "a" * 64


@pytest.mark.parametrize("value", ["", "A" * 64, "g" * 64, "a" * 63, "a" * 64 + "\n", "../" + A])
def test_bad_hashes_are_refused(value: str) -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        Artefact(value, 1)


@pytest.mark.parametrize(
    ("kind", "start", "length"),
    [
        (EvidenceKind.OFFSET, 0, None),
        (EvidenceKind.OFFSET, 0, 0),
        (EvidenceKind.OFFSET, -1, 4),
        (EvidenceKind.LINE, 0, None),
        (EvidenceKind.FUNCTION, 0x1000, 4),
    ],
)
def test_impossible_evidence_is_refused(kind: EvidenceKind, start: int, length: int | None) -> None:
    with pytest.raises(ValueError, match="evidence"):
        Evidence(A, kind, start, length)


def test_finding_needs_evidence() -> None:
    with pytest.raises(ValueError, match="needs evidence"):
        Finding("Looks bad", Severity.HIGH, Confidence.HIGH, ())


def test_failed_run_cannot_claim_anything() -> None:
    evidence = Evidence(A, EvidenceKind.OFFSET, 0, 1)
    finding = Finding("Looks bad", Severity.HIGH, Confidence.HIGH, (evidence,))
    with pytest.raises(ValueError, match="did not finish"):
        Run(A, "example", "1", "{}", Outcome.FAILED, 1.0, findings=(finding,))


def test_child_must_say_how_it_was_obtained() -> None:
    with pytest.raises(ValueError, match="together"):
        Appearance(A, "child", parent="b" * 64)

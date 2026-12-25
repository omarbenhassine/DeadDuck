from typing import Any

from measure import summarise


def row(verdict: str, seconds: float, failed: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "failed": list(failed),
        "first_verdict_seconds": 1.0,
        "seconds": seconds,
    }


def test_summary_counts_alarms_failures_and_times() -> None:
    rows = [row("no-threat-found", float(n)) for n in range(1, 99)]
    rows += [row("suspicious", 500.0, ("capa",)), row("malicious", 900.0)]
    summary = summarise(rows)
    assert summary["files"] == 100
    assert summary["suspicious or malicious"] == 2
    assert summary["with a failed check"] == 1
    assert summary["seconds to final verdict"] == {
        "median": 50.5,
        "95th percentile": 96.0,
        "longest": 900.0,
    }

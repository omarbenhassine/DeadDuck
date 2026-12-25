"""Turns capa's own report into findings."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

LIMITATION = "internal/limitation"
MAX_PLACES = 10
MB = 1024 * 1024

# How much each group of capabilities says on its own. Everything else is ordinary ("info").
WEIGHTS = [
    ("malware-family", "high", "high"),
    ("anti-analysis/packer", "medium", "medium"),
    ("anti-analysis/anti-vm", "medium", "low"),
    ("anti-analysis/anti-av", "medium", "medium"),
    ("anti-analysis/anti-debugging", "low", "low"),  # ordinary C++ start-up code does this too
    ("anti-analysis", "medium", "low"),
    ("collection", "medium", "medium"),
    ("impact", "medium", "medium"),
    ("persistence", "medium", "medium"),
    ("exploitation", "medium", "medium"),
    ("load-code/shellcode", "medium", "medium"),
    ("load-code/pe", "low", "low"),
    ("host-interaction/process/inject", "medium", "medium"),
    ("host-interaction/process/hollow", "medium", "medium"),
    ("communication/c2", "medium", "medium"),
    ("data-manipulation/encryption", "low", "low"),
    ("data-manipulation/encoding", "low", "low"),
]


@dataclass(frozen=True)
class Capability:
    name: str
    namespace: str
    severity: str
    confidence: str
    attack: tuple[str, ...]
    count: int
    functions: tuple[int, ...]  # where it was seen; empty if it concerns the whole file


def weight(namespace: str) -> tuple[str, str]:
    for start, severity, confidence in WEIGHTS:
        if namespace == start or namespace.startswith(start + "/"):
            return severity, confidence
    return "info", "medium"


def capabilities(report: dict[str, Any]) -> Iterator[Capability]:
    """Every capability in a fixed order, because capa's own order changes from run to run."""
    for name, rule in sorted(report["rules"].items()):
        meta = rule["meta"]
        namespace = meta.get("namespace") or ""
        # Building blocks of other rules are not capabilities themselves.
        if meta.get("lib") or meta.get("is_subscope_rule") or namespace.startswith("internal"):
            continue
        places = sorted(
            {
                address["value"]
                for address, _ in rule["matches"]
                if address.get("type") in ("absolute", "dn token")
                and isinstance(address.get("value"), int)
            }
        )
        severity, confidence = weight(namespace)
        yield Capability(
            name=name,
            namespace=namespace,
            severity=severity,
            confidence=confidence,
            attack=tuple(sorted({item["id"] for item in meta.get("attack", [])})),
            count=len(rule["matches"]),
            functions=tuple(places[:MAX_PLACES]),
        )


def limitations(report: dict[str, Any]) -> list[str]:
    """Why capa could not see all of the program, for example because it is packed."""
    return sorted(
        name.removeprefix("(internal) ").removesuffix(" file limitation")
        for name, rule in report["rules"].items()
        if (rule["meta"].get("namespace") or "").startswith(LIMITATION)
    )

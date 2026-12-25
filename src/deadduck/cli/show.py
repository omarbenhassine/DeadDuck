"""Prints cases, files and findings. Everything from a sample goes through ``printable``."""

import json
from collections.abc import Iterable, Iterator
from typing import Any

from deadduck.core.text import printable

RESULTS = {
    "malicious": "Malicious",
    "suspicious": "Suspicious",
    "no-threat-found": "No threat found",
    "unknown": "Unknown",
}
COLOURS = {"malicious": "31;1", "suspicious": "33;1", "no-threat-found": "36", "unknown": "35"}
SEVERITIES = ("high", "medium", "low", "info")
WIDTH = 72
SAMPLE = 256  # bytes of evidence to show


def case_name(number: int) -> str:
    return f"{number:04}"


def size(count: int) -> str:
    amount = float(count)
    for unit in ("bytes", "KB", "MB"):
        if amount < 1024:
            return f"{amount:.0f} {unit}" if unit == "bytes" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} GB"


def files(count: int) -> str:
    return "1 file" if count == 1 else f"{count} files"


def claim(finding: dict[str, Any]) -> str:
    """What a finding says, without the name of the rule, which ``show F-12`` gives."""
    text = finding["claim"]
    if finding["origin"] == "rule" and text.endswith("]"):
        text = text.rpartition(" [")[0]
    return printable(text, 100)


def summary(view: dict[str, Any], *, colour: bool, seconds: float | None = None) -> Iterator[str]:
    """The verdict of a case, why, what was not checked, and what to do next."""
    case, verdict = view["case"], view["verdict"]
    time = "" if seconds is None else f"   {seconds:.0f} s"
    count = files(len(view["files"]))
    yield f"Case {case_name(case['id'])}   {printable(case['title'], 60)}   {count}{time}"
    result = RESULTS[verdict["result"]]
    if colour:
        result = f"\x1b[{COLOURS[verdict['result']]}m{result}\x1b[0m"
    yield ""
    yield f"VERDICT  {result}   confidence: {verdict['confidence']}"
    known = {finding["id"]: finding for finding in view["findings"]}
    for sign, reasons in (("+", verdict["reasons_for"]), ("-", verdict["reasons_against"])):
        for number in reasons:
            finding = known[number]
            yield f"  {sign} {claim(finding):{WIDTH}}  F-{number:<4}  {finding['severity']}"
    if verdict["not_checked"]:
        yield ""
        yield "NOT CHECKED"
        yield from (f"  ! {printable(line, 300)}" for line in verdict["not_checked"])
    if step := next_step(view):
        yield ""
        yield f"NEXT  {step}"


def next_step(view: dict[str, Any]) -> str:
    case, verdict = case_name(view["case"]["id"]), view["verdict"]
    reasons = verdict["reasons_for"]
    return {
        "password": f"deadduck add-password {case}",
        "continue": f"deadduck resume {case}",
        "read": f"deadduck show F-{reasons[0]}" if reasons else "",
        "limits": f"deadduck resume {case} with higher limits, see deadduck resume --help",
        "retry": f"deadduck doctor, then deadduck resume {case}",
        "manual": f"deadduck tree {case}, then look at the listed files by hand",
        "none": "",
    }[verdict["next"]]


def findings(view: dict[str, Any]) -> Iterator[str]:
    names = {file["sha256"]: file["found"][0]["name"] for file in view["files"]}
    order = {name: place for place, name in enumerate(SEVERITIES)}
    for finding in sorted(view["findings"], key=lambda f: (order[f["severity"]], f["id"])):
        where = printable(names.get(finding["file"], finding["file"][:12]), 40)
        yield f"  F-{finding['id']:<5} {finding['severity']:6}  {claim(finding)}  ({where})"


def tree(view: dict[str, Any]) -> Iterator[str]:
    """Every file under the one it came from. A file that turns up again is not opened again."""
    known = {file["sha256"]: file for file in view["files"]}
    children: dict[str | None, list[tuple[str, dict[str, Any]]]] = {}
    for file in view["files"]:
        for place in file["found"]:
            children.setdefault(place["parent"], []).append((file["sha256"], place))
    opened: set[str] = set()

    # A list of open branches instead of recursion, because a hostile case can be deep.
    waiting = [(sha256, place, "", "") for sha256, place in reversed(children.get(None, []))]
    while waiting:
        sha256, place, first, rest = waiting.pop()
        file = known[sha256]
        how = f" {place['how']}" if place["how"] not in (None, "extracted") else ""
        again = "  (shown above)" if sha256 in opened and children.get(sha256) else ""
        yield (
            f"{first}{printable(place['name'], 80)}  {file['type'] or 'not identified'}  "
            f"{size(file['size'])}  {sha256[:12]}{how}{again}"
        )
        if sha256 in opened:
            continue
        opened.add(sha256)
        below = children.get(sha256, [])
        for number, (child, where) in reversed(list(enumerate(below))):
            last = number == len(below) - 1
            waiting.append(
                (child, where, rest + ("└─ " if last else "├─ "), rest + ("   " if last else "│  "))
            )


def defanged(kind: str, value: str) -> str:
    """An address that cannot be clicked or opened by accident."""
    if kind == "url":
        start, colon, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        scheme = start.lower().replace("http", "hxxp")
        return f"{scheme}{colon}{host.replace('.', '[.]')}{slash}{path}" if colon else value
    if kind in ("domain", "ip", "email"):
        return value.replace(".", "[.]").replace("@", "[@]")
    return value


def indicators(view: dict[str, Any], *, raw: bool) -> Iterator[str]:
    for item in view["indicators"]:
        value = item["value"] if raw else defanged(item["kind"], item["value"])
        yield f"{item['kind']:12}  {printable(value, 500)}"
    for file in view["files"]:
        yield f"{'sha256':12}  {file['sha256']}"


def finding(
    item: dict[str, Any], name: str, pieces: Iterable[tuple[str, int, bytes]]
) -> Iterator[str]:
    """``pieces`` are the evidence: what to call each, where it starts, and its bytes if any."""
    yield f"F-{item['id']}   {printable(item['claim'], 500)}"
    yield ""
    yield f"severity    {item['severity']}"
    yield f"confidence  {item['confidence']}"
    if item["attack"]:
        yield f"ATT&CK      {', '.join(item['attack'])}"
    yield f"found by    {item['plugin']}"
    yield f"in          {printable(name, 80)}  {item['file'][:12]}"
    for where, start, data in pieces:
        yield ""
        yield f"EVIDENCE  {where}"
        yield from hexadecimal(data, start)


def hexadecimal(data: bytes, start: int) -> Iterator[str]:
    for at in range(0, len(data), 16):
        row = data[at : at + 16]
        letters = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in row)
        yield f"  {start + at:08x}  {row.hex(' '):47}  {letters}"


def file(entry: dict[str, Any], view: dict[str, Any]) -> Iterator[str]:
    yield f"sha256  {entry['sha256']}"
    yield f"size    {size(entry['size'])}"
    yield f"type    {entry['type'] or 'not identified'}"
    for place in entry["found"]:
        origin = f"  {place['how']} from {place['parent'][:12]}" if place["parent"] else ""
        yield f"name    {printable(place['name'], 200)}{origin}"
    yield ""
    yield "CHECKS"
    runs = [run for run in view["runs"] if run["file"] == entry["sha256"]]
    for run in runs:
        note = f"  {printable(run['message'], 300)}" if run["message"] else ""
        yield f"  {run['plugin']:16} {run['outcome']:10} {run['seconds']:5.1f} s{note}"
    mine = [item for item in view["findings"] if item["file"] == entry["sha256"]]
    if mine:
        yield ""
        yield "FINDINGS"
        yield from findings({**view, "findings": mine})
    for run in runs:
        if run["facts"]:
            yield ""
            yield f"FACTS from {run['plugin']}"
            lines = json.dumps(run["facts"], indent=2, ensure_ascii=False).split("\n")
            yield from (f"  {printable(line, 200)}" for line in lines[:60])
            if len(lines) > 60:
                yield f"  and {len(lines) - 60} more lines, see --json"

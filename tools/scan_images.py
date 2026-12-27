"""Looks for known flaws in the analysis images, with Google's OSV-Scanner.

    uv run python tools/scan_images.py            scan the images that are on this computer
    uv run python tools/scan_images.py --build    build them all first

It fails if a critical flaw could have been fixed for more than a week. A flaw that cannot be used
in DeadDuck can be accepted for some time in tools/accepted_flaws.toml, with the reason.

Nothing about the images is sent anywhere. The scanner downloads the list of all known flaws
instead, and compares it here.
"""

import argparse
import json
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from deadduck.core.plugin import built_in
from make_bundle import build_images, fetch

SCANNER = "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64"
SHA256 = "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"
ACCEPTED = Path(__file__).with_name("accepted_flaws.toml")
CRITICAL, HIGH = 9.0, 7.0  # on the usual scale from 0 to 10 (CVSS)
TIME_TO_FIX = timedelta(days=7)


@dataclass
class Flaw:
    name: str
    package: str
    version: str
    score: float | None  # None if nobody rated it yet
    known_since: date
    fixed_in: str  # empty if there is no fix
    images: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.name, self.package, self.version


def flaws(image: str, answer: dict[str, Any]) -> Iterator[Flaw]:
    """What the scanner says about one image."""
    for result in answer["results"]:
        for entry in result["packages"]:
            package = entry["package"]
            details = {item["id"]: item for item in entry.get("vulnerabilities", [])}
            for group in entry.get("groups", []):
                same = [details[name] for name in group["ids"] if name in details]
                yield Flaw(
                    name=min(group["ids"]),
                    package=package["name"],
                    version=package["version"],
                    score=float(group["max_severity"]) if group.get("max_severity") else None,
                    known_since=min(_day(item) for item in same),
                    fixed_in=", ".join(sorted(set(_fixes(package, same)))),
                    images={image},
                )


def _day(item: dict[str, Any]) -> date:
    return datetime.fromisoformat(item.get("published") or item["modified"]).date()


def _fixes(package: dict[str, Any], same: Iterable[dict[str, Any]]) -> Iterator[str]:
    """The versions that repair this very package. One flaw can concern several packages."""
    for item in same:
        for affected in item.get("affected", []):
            about = affected.get("package", {})
            if (about.get("name"), about.get("ecosystem")) != (
                package["name"],
                package["ecosystem"],
            ):
                continue
            for span in affected.get("ranges", []):
                yield from (event["fixed"] for event in span["events"] if "fixed" in event)


def together(found: Iterable[Flaw]) -> list[Flaw]:
    """Each flaw once, with every image that has it, the worst first."""
    known: dict[tuple[str, str, str], Flaw] = {}
    for flaw in found:
        known.setdefault(flaw.key, flaw).images |= flaw.images
    return sorted(known.values(), key=lambda flaw: (-(flaw.score or 0), flaw.key))


def accepted(text: str, today: date) -> set[str]:
    """The flaws that somebody accepted, as long as that lasts."""
    names = set()
    for entry in tomllib.loads(text).get("flaw", []):
        if set(entry) != {"name", "reason", "until"} or not entry["reason"].strip():
            raise SystemExit("every accepted flaw needs a name, a reason and a date in 'until'")
        if entry["until"] >= today:
            names.add(entry["name"])
    return names


def overdue(found: Iterable[Flaw], fine: Collection[str], today: date) -> list[Flaw]:
    return [
        flaw
        for flaw in found
        if (flaw.score or 0) >= CRITICAL
        and flaw.fixed_in
        and flaw.name not in fine
        and today - flaw.known_since > TIME_TO_FIX
    ]


def summary(images: int, found: list[Flaw], late: list[Flaw]) -> str:
    """The result as Markdown, for a person."""
    serious = [flaw for flaw in found if (flaw.score or 0) >= HIGH]
    unrated = sum(flaw.score is None for flaw in found)
    lines = [
        "# Known flaws in the analysis images",
        "",
        f"{images} images, {len(found)} different known flaws: "
        f"{sum((flaw.score or 0) >= CRITICAL for flaw in found)} critical, "
        f"{sum(HIGH <= (flaw.score or 0) < CRITICAL for flaw in found)} high, "
        f"{unrated} not rated yet. {sum(bool(flaw.fixed_in) for flaw in found)} have a fix.",
        "",
        f"**{len(late)} critical flaws could have been fixed for more than a week.**",
        "",
        "| Score | Flaw | Part | Known since | Fixed in | Images |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {flaw.score} | [{flaw.name}](https://osv.dev/vulnerability/{flaw.name})"
        f" | {flaw.package} {flaw.version} | {flaw.known_since} | {flaw.fixed_in or 'no fix yet'}"
        f" | {'all' if len(flaw.images) == images else ', '.join(sorted(flaw.images))} |"
        for flaw in serious
    ]
    return "\n".join([*lines, ""])


def scan(scanner: Path, image: str, folder: Path) -> dict[str, Any]:
    target = folder / "answer.json"
    target.unlink(missing_ok=True)
    command = [str(scanner), "scan", "image", "--offline", "--download-offline-databases"]
    command += ["--all-packages", "--format=json", f"--output-file={target}", image]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    # 0 means no flaw and 1 means some. The log also names what the scanner could not do.
    if done.returncode not in (0, 1) or "Error during" in done.stderr or not target.exists():
        raise SystemExit(f"{image} was not scanned:\n{done.stderr[-2000:]}")
    answer: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
    if not any(result["packages"] for result in answer["results"]):
        raise SystemExit(f"the scanner saw no packages at all in {image}")
    return answer


def main() -> int:
    parser = argparse.ArgumentParser(description="Look for known flaws in the analysis images.")
    parser.add_argument("--build", action="store_true", help="build every image first")
    parser.add_argument("--summary", type=Path, help="also add the result to this file")
    asked = parser.parse_args()
    plugins = built_in()
    if asked.build:
        build_images(plugins)
    images = [plugin.image for plugin, _ in plugins]
    today = datetime.now(UTC).date()
    fine = accepted(ACCEPTED.read_text(encoding="utf-8"), today)
    found: list[Flaw] = []
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        scanner = folder / "osv-scanner"
        fetch(SCANNER, SHA256, scanner)
        scanner.chmod(0o700)
        for number, image in enumerate(images, 1):
            print(f"{number}/{len(images)}  {image}", flush=True)
            found += flaws(image.partition(":")[0], scan(scanner, image, folder))
    listed = together(found)
    late = overdue(listed, fine, today)
    text = summary(len(images), listed, late)
    print(text)
    if asked.summary:
        with asked.summary.open("a", encoding="utf-8") as file:
            file.write(text)
    return 1 if late else 0


if __name__ == "__main__":
    sys.exit(main())

"""Fail when a runtime dependency is missing from components.toml or has an unapproved licence.

Copyleft tools may still be used, but only as separate programs the user downloads. They are
registered with ``use = "separate-download"`` and must never become Python dependencies.
"""

import re
import sys
import tomllib
from importlib.metadata import PackageNotFoundError, requires
from pathlib import Path
from typing import Any

from packaging.requirements import Requirement

APPROVED_LICENCES = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "ISC",
        "MIT",
        "MIT-0",
        "MPL-2.0",
        "OFL-1.1",  # only for fonts
        "PSF-2.0",
        "Python-2.0",
        "Unlicense",
        "Zlib",
    }
)
USES = frozenset({"integrate", "separate-download"})
KINDS = frozenset({"python", "tool"})
FIELDS = ("name", "kind", "licence", "use", "source")


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def runtime_dependencies(root: str = "deadduck") -> set[str]:
    """Names of every installed distribution that ``root`` needs, directly or indirectly."""
    found: set[str] = set()
    queue = [root]
    while queue:
        try:
            requirements = requires(queue.pop()) or []
        except PackageNotFoundError:
            continue
        for requirement in map(Requirement, requirements):
            if requirement.marker and not requirement.marker.evaluate({"extra": ""}):
                continue  # For another system or Python version, or an optional extra.
            if (name := normalise(requirement.name)) not in found:
                found.add(name)
                queue.append(name)
    return found


def image_dependencies(plugins: Path) -> set[str]:
    """Names of every Python package pinned for a plugin's image."""
    pinned = re.compile(r"^([A-Za-z0-9][\w.-]*)==", re.MULTILINE)
    return {
        normalise(name)
        for file in plugins.glob("*/requirements.txt")
        for name in pinned.findall(file.read_text(encoding="utf-8"))
    }


def problems(components: list[dict[str, Any]], dependencies: set[str]) -> list[str]:
    result: list[str] = []
    registered: set[str] = set()
    for entry in components:
        label = entry.get("name", "<unnamed>")
        missing = [field for field in FIELDS if not entry.get(field)]
        if missing:
            result.append(f"{label}: missing {', '.join(missing)}")
            continue
        if entry["kind"] not in KINDS:
            result.append(f"{label}: unknown kind {entry['kind']!r}")
        if entry["use"] not in USES:
            result.append(f"{label}: unknown use {entry['use']!r}")
        if entry["use"] == "integrate" and set(entry["licence"].split(" AND ")) - APPROVED_LICENCES:
            result.append(f"{label}: licence {entry['licence']} is not approved for integration")
        if entry["kind"] == "python" and entry["use"] == "integrate":
            registered.add(normalise(label))
    result.extend(
        f"{name}: runtime dependency is not in components.toml"
        for name in sorted(dependencies - registered)
    )
    return result


def page(components: list[dict[str, Any]]) -> str:
    """The register as a page to read."""
    rows = sorted(components, key=lambda entry: normalise(entry["name"]))
    how = {"integrate": "yes", "separate-download": "no, downloaded from its own site"}
    lines = [
        "# Licences of the components",
        "",
        "DeadDuck itself is under the MIT licence. `components.toml` lists everything it builds on,"
        " and this page is made from it by `tools/check_components.py --write`.",
        "",
        "The offline installer also holds a Debian base system, Python, Java and 7-Zip. You may use"
        " it inside your own organisation. Some parts, such as those under the GPL and the LGPL,"
        " have conditions for passing copies on. If you give the installer to anyone else, offer"
        " their source code with it. `tools/make_sources.py` collects that in one file.",
        "",
        "Each analysis tool keeps the licences of its parts: those of Debian packages in"
        " `/usr/share/doc`, those of Python packages next to the package, and most others in"
        " `/usr/share/licenses`. The packed Python has them in its folder `licences`.",
        "",
        "This list names what DeadDuck uses directly. `tools/make_components.py` lists everything"
        " in an installer, down to the libraries built into other parts, and follows every file to its"
        " part. It stops at a file or a licence that it does not know. For a few programs it relies"
        " on `tools/licences.toml`, which says who names those libraries. Nobody with legal"
        " training has read either list.",
        "",
        "| Component | Licence | Part of DeadDuck | Source |",
        "|---|---|---|---|",
        *(
            f"| {entry['name']} | {entry['licence']} | {how[entry['use']]} | <{entry['source']}> |"
            for entry in rows
        ),
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    register = tomllib.loads(Path("components.toml").read_text(encoding="utf-8"))
    needed = runtime_dependencies() | image_dependencies(Path("src/deadduck/plugins"))
    found = problems(register["component"], needed)
    if not found:
        wanted, target = page(register["component"]), Path("docs/licences.md")
        if "--write" in sys.argv[1:]:
            target.write_text(wanted, encoding="utf-8")
        elif not target.is_file() or target.read_text(encoding="utf-8") != wanted:
            found = [f"{target} is out of date. Run: python tools/check_components.py --write"]
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())

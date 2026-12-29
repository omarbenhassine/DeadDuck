"""Refuses to build a release from the wrong commit. For the release workflow on GitHub.

    uv run python tools/check_release.py v0.1.0b1

The tag has to name the version in pyproject.toml. The commit has to be on main, with green checks.
The signing step has to wait for a person, and there must be no release with this tag yet.
"""

import json
import os
import subprocess
import sys
from typing import Any

from deadduck import __version__
from release_notes import ROOT, UNDATED, entry

GATE = "all-checks"  # the one check that needs all the others, in checks.yml
ENVIRONMENT = "release"  # where the signing job runs, in release.yml


def problems(
    tag: str,
    version: str,
    on_main: bool,
    checks: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    releases: list[str],
    date: str,
) -> list[str]:
    result = []
    if tag != f"v{version}":
        result.append(f"the tag is {tag}, and pyproject.toml says {version}")
    if not on_main:
        result.append("this commit is not on main")
    gates = [
        check
        for check in checks
        if check["name"] == GATE and check["app"]["slug"] == "github-actions"
    ]
    if not gates:
        result.append(f"{GATE} did not run for this commit")
    elif any(check["conclusion"] != "success" for check in gates):
        result.append(f"{GATE} is not green for this commit")
    if not any(rule["type"] == "required_reviewers" and rule["reviewers"] for rule in rules):
        result.append(f"the environment '{ENVIRONMENT}' does not ask a person before it signs")
    if date == UNDATED:
        result.append(f"CHANGELOG.md still says '{UNDATED}' instead of the date")
    if tag in releases:
        result.append(f"there is a release {tag} already")
    return result


def ask(path: str) -> Any:
    """What GitHub says, or None if it knows no such thing."""
    address = f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    done = subprocess.run(["gh", "api", address], capture_output=True, text=True, check=False)
    if done.returncode:
        if "HTTP 404" in done.stderr:
            return None
        raise SystemExit(done.stderr)
    return json.loads(done.stdout)


def main() -> int:
    tag, commit = sys.argv[1], os.environ["GITHUB_SHA"]
    main_branch = ["git", "merge-base", "--is-ancestor", commit, "origin/main"]
    on_main = subprocess.run(main_branch, check=False).returncode == 0
    runs = ask(f"commits/{commit}/check-runs?check_name={GATE}&per_page=100") or {}
    environment = ask(f"environments/{ENVIRONMENT}") or {}
    found = problems(
        tag,
        __version__,
        on_main,
        runs.get("check_runs", []),
        environment.get("protection_rules", []),
        [release["tag_name"] for release in ask("releases?per_page=100") or []],
        entry(__version__, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))[0],
    )
    for problem in found:
        print(f"No release: {problem}.", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

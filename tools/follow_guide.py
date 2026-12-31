"""Follows docs/verify.md with real files, before a release is drafted. For the release workflow.

    python3 tools/follow_guide.py FOLDER

The folder holds what the guide tells people to download: the installer and its signature. Every
command runs as it is written there, first with a network and then without one. Stops at the first
that fails.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

GUIDE = Path(__file__).resolve().parent.parent / "docs/verify.md"
NOWHERE = "http://127.0.0.1:9"  # as a proxy, it leaves programs without a network


def commands() -> list[str]:
    """How to get gh, the check, how to get the keys, and the check without a network."""
    return re.findall(r"^```sh\n(.*?)^```$", GUIDE.read_text("utf-8"), re.MULTILINE | re.DOTALL)


def follow(folder: Path) -> None:
    get, check, keys, alone = commands()
    [path] = re.findall(r"^export PATH=.*$", get, re.MULTILINE)
    # As a person sees it who has no account at GitHub.
    person = {"PATH": os.environ["PATH"], "HOME": str(folder), "GH_FORCE_TTY": "1", "NO_COLOR": "1"}
    if proxy := os.environ.get("HTTPS_PROXY"):
        person["HTTPS_PROXY"] = proxy
    cut_off = person | {"HTTPS_PROXY": NOWHERE}
    for command, environment in (
        (get, person),
        (f"{path}\n{check}", person),
        (f"{path}\n{keys}", person),
        (alone, cut_off),
    ):
        print(command, flush=True)
        done = subprocess.run(
            ["sh", "-ec", command], cwd=folder, env=environment, capture_output=True, text=True
        )
        answer = done.stdout + done.stderr
        print(answer, flush=True)
        if done.returncode:
            raise SystemExit("The guide for checking a download does not work with these files.")
        if "attestation verify" in command and "✓ Verification succeeded!" not in answer:
            raise SystemExit("The check did not give the answer that the guide promises.")


if __name__ == "__main__":
    follow(Path(sys.argv[1]).resolve())

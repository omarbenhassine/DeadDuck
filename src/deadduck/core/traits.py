"""What makes a file recognisable, taken from what the analysers noted about it."""

import re
from collections.abc import Iterator

from deadduck.core.model import Run

MADE_UP = {"create-mutex": "mutex", "create-service": "service"}
# Windows and its parts make these themselves, or they are too short to mean anything.
COMMON = re.compile(
    r"(?:(?:Local|Global|Session)\\|\\(?:Sessions\\\d+\\)?BaseNamedObjects\\)*"
    r"(?:.{0,5}$|SM0:|_?!|Zone|IESQMMUTEX|WininetS|WininetC|RasPbFile|CicLoad|MSCTF|DBWin|"
    r"ShimCache|C:\*|CLR_|\.NET|OfficeS|MidiMapper|oleacc|__DDraw|_SHuassist|Shell\.CMruPidl)",
    re.I,
)


def traits(run: Run) -> Iterator[tuple[str, str]]:
    """What makes the file of this run recognisable."""
    facts = run.facts
    for event in run.events:
        # Names that a program makes up, and that its next version often keeps.
        if event.action in MADE_UP and not COMMON.match(event.target):
            yield MADE_UP[event.action], event.target
    if run.plugin == "identify":
        yield "tlsh", str(facts.get("tlsh") or "")
    elif run.plugin == "windows-program":
        # Every .NET program names the same one function, so its import hash says nothing.
        if not facts.get("dotnet"):
            yield "import-hash", str(facts.get("import_hash") or "")
        yield "debug-path", str(facts.get("debug_path") or "")
        signature = facts.get("signature")
        signers = signature.get("signers") if isinstance(signature, dict) else None
        for signer in signers if isinstance(signers, list) else []:
            if isinstance(signer, dict):
                yield "signer", str(signer.get("subject") or "")
    elif run.plugin == "dotnet":
        yield "module-id", str(facts.get("module_id") or "")
    elif run.plugin == "capa":
        found = facts.get("capabilities")
        for item in found if isinstance(found, list) else []:
            if isinstance(item, dict):
                yield "capability", str(item.get("name") or "")

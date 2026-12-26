"""What makes a file recognisable, taken from what the analysers noted about it."""

from collections.abc import Iterator

from deadduck.core.model import Run


def traits(run: Run) -> Iterator[tuple[str, str]]:
    """What makes the file of this run recognisable."""
    facts = run.facts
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

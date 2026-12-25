"""Rule bundles: folders of YARA rules with a ``bundle.toml`` that says where they come from.

Run as a program while the image is built. It refuses a bundle with a mistake in it.
"""

import json
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

SEVERITIES = ("info", "low", "medium", "high")
CONFIDENCES = ("low", "medium", "high")
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
FIELDS = ("name", "version", "licence", "source")


class BundleError(Exception):
    pass


def read_bundle(folder: Path) -> dict[str, str]:
    try:
        table = tomllib.loads((folder / "bundle.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BundleError(f"{folder.name}: bundle.toml cannot be read: {error}") from error
    if set(table) != set(FIELDS) or not all(isinstance(v, str) and v for v in table.values()):
        raise BundleError(f"{folder.name}: bundle.toml needs exactly {', '.join(FIELDS)}, as text")
    if table["name"] != folder.name:
        raise BundleError(f"{folder.name}: the folder and the bundle have different names")
    if not any(folder.glob("*.yar")):
        raise BundleError(f"{folder.name}: there are no .yar files")
    return table


def describe(name: str, metadata: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    """What to report when a rule matches. Rules written for other tools get careful defaults."""
    meta: Mapping[str, Any] = dict(metadata)
    severity = str(meta.get("severity", "medium")).lower()
    confidence = str(meta.get("confidence", "low")).lower()
    return {
        "claim": str(meta.get("description") or name.replace("_", " "))[:400],
        "severity": severity if severity in SEVERITIES else "medium",
        "confidence": confidence if confidence in CONFIDENCES else "low",
        "attack": [t for t in re.split(r"[,\s]+", str(meta.get("attack", ""))) if t],
    }


def mistakes(name: str, metadata: Iterable[tuple[str, Any]]) -> list[str]:
    """What is wrong with a rule's metadata, if it uses DeadDuck's fields."""
    meta = dict(metadata)
    found = []
    if "severity" in meta and meta["severity"] not in SEVERITIES:
        found.append(f"{name}: severity must be one of {', '.join(SEVERITIES)}")
    if "confidence" in meta and meta["confidence"] not in CONFIDENCES:
        found.append(f"{name}: confidence must be one of {', '.join(CONFIDENCES)}")
    for technique in describe(name, metadata)["attack"]:
        if not TECHNIQUE.fullmatch(technique):
            found.append(f"{name}: {technique!r} is not an ATT&CK technique")
    return found


def main() -> None:
    import yara_x  # only in the image

    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    bundles = {}
    compiler = yara_x.Compiler()
    for folder in sorted(path for path in source.iterdir() if path.is_dir()):
        bundles[folder.name] = read_bundle(folder)
        compiler.new_namespace(folder.name)
        for file in sorted(folder.glob("*.yar")):
            compiler.add_source(file.read_text(encoding="utf-8"), origin=file.name)
    rules = compiler.build()
    with target.open("wb") as output:
        rules.serialize_into(output)
    problems = [text for rule in rules for text in mistakes(rule.identifier, rule.metadata)]
    if problems:
        raise SystemExit("\n".join(problems))
    target.with_suffix(".json").write_text(json.dumps(bundles), encoding="utf-8")


if __name__ == "__main__":
    main()

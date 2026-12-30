"""What the installer wrote down about this copy of DeadDuck.

Other copies on the same computer can bring other analysis tools under the same names. So an
installed copy knows its own ones by their exact contents, and has a security profile of its own.
A copy that runs from the source code has no such record, and uses the names.
"""

import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

RECORD = "installed.toml"  # next to the packed Python


class RecordError(Exception):
    pass


@dataclass(frozen=True)
class Installed:
    images: Mapping[str, str] = field(default_factory=dict)  # name and version, to the exact image
    profile: str = ""


def read_record(python: Path | None = None) -> Installed:
    path = (python or Path(sys.prefix)).parent / RECORD
    try:
        table = tomllib.loads(path.read_text(encoding="utf-8"))
        images, profile = table["images"], table["profile"]
    except FileNotFoundError:
        return Installed()
    except (OSError, ValueError, KeyError) as error:
        raise RecordError(f"{path} is damaged. Run the installer again") from error
    texts = isinstance(images, dict) and all(isinstance(value, str) for value in images.values())
    if not texts or not isinstance(profile, str):
        raise RecordError(f"{path} is damaged. Run the installer again")
    return Installed(images, profile)

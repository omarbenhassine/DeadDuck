"""Drafts a YARA rule for one file, and tries it on harmless files before anybody sees it.

A worker picks the texts and tries the rules, as it reads files that may be hostile. The rule
itself is written here, from texts that are checked first. It is a draft: a person decides.
"""

import json
import os
import stat
import struct
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from deadduck.core.model import Artefact, Outcome, now
from deadduck.core.store import Store
from deadduck.core.worker import MB, Limits, Runner, WorkerError

LIMITS = Limits(seconds=600, memory_mb=1536, output_mb=1, files=1)
MODULE = "deadduck.plugins.yara.draft"
SIZE = struct.Struct(">Q")
LARGEST = 64 * MB  # of one harmless file
BATCH = 128 * MB
MAX_FILES = 50_000
FEWEST, MOST = 3, 12  # texts in a rule
MAX_TEXTS = 100
PRINTABLE = frozenset(map(chr, range(0x20, 0x7F)))
HEADS = {
    "windows/exe": ("4d5a", "uint16(0) == 0x5a4d"),
    "windows/dll": ("4d5a", "uint16(0) == 0x5a4d"),
    "windows/driver": ("4d5a", "uint16(0) == 0x5a4d"),
    "linux/elf": ("7f454c46", "uint32(0) == 0x464c457f"),
}


class DraftError(Exception):
    """No rule can be drafted, and why."""


@dataclass(frozen=True)
class Text:
    """A text in the file that the rule looks for."""

    offset: int
    encoding: str  # "ascii" or "utf-16"
    text: str

    def __post_init__(self) -> None:
        fits = 8 <= len(self.text) <= 100 and set(self.text) <= PRINTABLE
        if self.encoding not in ("ascii", "utf-16") or self.offset < 0 or not fits:
            raise ValueError("not a text for a rule")


@dataclass(frozen=True)
class Trial:
    """What came of trying a rule on harmless files."""

    files: int = 0
    same_kind: int = 0  # how many begin like the file that the rule is for
    matched: int = 0
    skipped: int = 0  # too large, or could not be read
    patterns: frozenset[str] = frozenset()

    def __add__(self, other: "Trial") -> "Trial":
        return Trial(
            self.files + other.files,
            self.same_kind + other.same_kind,
            self.matched + other.matched,
            self.skipped + other.skipped,
            self.patterns | other.patterns,
        )


@dataclass(frozen=True)
class YaraDraft:
    rule: str
    texts: tuple[Text, ...]
    trial: Trial  # of exactly this rule
    dropped: int  # texts that harmless files have too

    @property
    def caution(self) -> str:
        """What the trial does not show, or an empty text."""
        if not self.trial.same_kind:
            return "not tried on harmless files of the same kind"
        if self.trial.same_kind < 100:
            return f"tried on only {self.trial.same_kind} harmless files of the same kind"
        return ""


def quoted(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write(
    artefact: Artefact, texts: Sequence[Text], *, any_text: bool = False, trial: Trial | None = None
) -> str:
    """The rule. Every text in it is plain ASCII, and quoted."""
    name = f"draft_{artefact.sha256[:12]}"
    tried = "not tried yet" if trial is None else f"{trial.matched} of {trial.files} harmless files"
    lines = [
        f"rule {name}",
        "{",
        "    meta:",
        '        description = "Draft by DeadDuck. Read it, and try it, before you use it"',
        f'        sha256 = "{artefact.sha256}"',
        f'        date = "{now():%Y-%m-%d}"',
        f'        matched = "{tried}"',
        "    strings:",
    ]
    for number, text in enumerate(texts, 1):
        kind = "ascii" if text.encoding == "ascii" else "wide"
        lines.append(f"        $s{number} = {quoted(text.text)} {kind}")
    if any_text:
        condition = "any of them"
    else:
        # A new version of the same malware may lack some of the texts.
        needed = len(texts) if len(texts) <= 4 else -(-len(texts) * 2 // 3)
        parts = [f"filesize < {max(artefact.size * 3 // 1024, 10)}KB", f"{needed} of them"]
        if artefact.type in HEADS:
            parts.insert(0, HEADS[artefact.type][1])
        condition = " and ".join(parts)
    return "\n".join([*lines, "    condition:", f"        {condition}", "}", ""])


def harmless_files(folders: Sequence[Path]) -> Iterator[Path]:
    """Every ordinary file in these folders. Links are not followed."""
    for folder in folders:
        if folder.is_file():
            yield folder
        for place, below, names in os.walk(folder):
            below.sort()
            for name in sorted(names):
                path = Path(place, name)
                if not path.is_symlink():
                    yield path


def read(path: Path) -> bytes | None:
    """The file, or None if it is too large, not an ordinary file, or cannot be read."""
    try:
        handle = os.open(
            path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        )
        with os.fdopen(handle, "rb") as file:
            about = os.fstat(file.fileno())
            if not stat.S_ISREG(about.st_mode) or about.st_size > LARGEST:
                return None
            data = file.read(LARGEST + 1)
    except OSError:
        return None
    return data if len(data) <= LARGEST else None


class Drafter:
    def __init__(
        self,
        runner: Runner,
        store: Store,
        image: str,
        report: Callable[[str], None] | None = None,
    ) -> None:
        self._runner = runner
        self._store = store
        self._image = image
        self._report = report or (lambda _: None)

    def draft(self, artefact: Artefact, harmless: Sequence[Path] = ()) -> YaraDraft:
        """Raises DraftError if the file has too little that harmless files do not have."""
        self._report("picking texts out of the file")
        texts = self._pick(artefact)
        found = len(texts)
        self._require(texts, "the file has too few telling texts")
        trial = self._try(write(artefact, texts, any_text=True), artefact, harmless)
        texts = [t for n, t in enumerate(texts, 1) if f"$s{n}" not in trial.patterns]
        self._require(texts, "harmless files have nearly all of its texts too")
        chosen = sorted(texts[:MOST], key=lambda text: text.offset)
        rule = write(artefact, chosen)
        self._report("trying the rule on the file itself")
        own = self._ask(
            {"step": "try", "rule": rule, "head": "", "own": False},
            [SIZE.pack(artefact.size), *self._store.read(artefact.sha256)],
            artefact.size + SIZE.size,
        )
        if own.matched != 1:
            raise DraftError("the drafted rule does not match the file itself")
        # The rule that is tried is the rule that is given, apart from the line with the result.
        final = self._try(rule, artefact, harmless)
        if final.matched:
            raise DraftError(f"the drafted rule matches {final.matched} harmless files")
        return YaraDraft(
            write(artefact, chosen, trial=final), tuple(chosen), final, found - len(texts)
        )

    @staticmethod
    def _require(texts: Sequence[Text], problem: str) -> None:
        if len(texts) < FEWEST:
            raise DraftError(f"{problem}, so a rule would match too much")

    def _pick(self, artefact: Artefact) -> list[Text]:
        answer = self._run({"step": "pick"}, self._store.read(artefact.sha256), artefact.size)
        try:
            texts = [
                Text(int(item["offset"]), item["encoding"], item["text"])
                for item in answer["texts"][:MAX_TEXTS]
            ]
        except (KeyError, TypeError, ValueError):
            raise DraftError("the worker's answer was refused") from None
        if any(text.offset >= artefact.size for text in texts):
            raise DraftError("the worker's answer was refused")
        return list(dict.fromkeys(texts))

    def _try(self, rule: str, artefact: Artefact, harmless: Sequence[Path]) -> Trial:
        head = HEADS.get(artefact.type or "", ("", ""))[0]
        asked = {"step": "try", "rule": rule, "head": head}
        self._report("trying it on DeadDuck's own harmless files")
        total = self._ask({**asked, "own": True}, [b"-"], 1)
        batch: list[bytes] = []
        size = count = 0
        for path in harmless_files(harmless):
            data = read(path)
            if data is None:
                total += Trial(skipped=1)
                continue
            if batch and size + len(data) + SIZE.size > BATCH:
                total += self._ask({**asked, "own": False}, batch, size)
                batch, size = [], 0
                self._report(f"tried it on {total.files} harmless files")
            batch += (SIZE.pack(len(data)), data)
            size += len(data) + SIZE.size
            count += 1
            if count > MAX_FILES:
                raise DraftError(f"more than {MAX_FILES} harmless files. Choose a smaller folder")
        if batch:
            total += self._ask({**asked, "own": False}, batch, size)
        return total

    def _ask(self, asked: dict[str, Any], sample: Sequence[bytes], size: int) -> Trial:
        answer = self._run(asked, sample, size)
        try:
            numbers = [answer[name] for name in ("files", "same_kind", "matched")]
            if any(type(number) is not int or number < 0 for number in numbers):
                raise ValueError
            return Trial(
                numbers[0], numbers[1], numbers[2], 0, frozenset(map(str, answer["patterns"]))
            )
        except (KeyError, TypeError, ValueError):
            raise DraftError("the worker's answer was refused") from None

    def _run(self, asked: dict[str, Any], sample: Any, size: int) -> dict[str, Any]:
        done = self._runner.run(
            self._image,
            ["python", "-I", "-m", MODULE],
            sample,
            size,
            _keep_nothing,
            LIMITS,
            json.dumps(asked),
        )
        if done.outcome is not Outcome.OK or done.result is None:
            raise DraftError(done.message or "the worker gave no answer")
        try:
            answer = json.loads(done.result)
        except (ValueError, RecursionError):
            answer = None
        if not isinstance(answer, dict):
            raise DraftError("the worker's answer was refused")
        return answer


def _keep_nothing(_source: BinaryIO, _largest: int) -> Artefact:
    raise WorkerError("the worker sent a file that nobody asked for")

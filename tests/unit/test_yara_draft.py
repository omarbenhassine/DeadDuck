"""Drafting a YARA rule, with a stand-in for the worker that only knows plain texts."""

import io
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, cast

import pytest

from deadduck.core.model import Artefact, Outcome
from deadduck.core.store import Store
from deadduck.core.worker import Runner, WorkerResult
from deadduck.core.yara_draft import Drafter, DraftError, Text, quoted, write
from deadduck.plugins.yara import draft as worker

TELLING = [f"C:\\work\\project{letter * 3}\\secret.pdb" for letter in "abcdef"]
SAMPLE = b"MZ\0" + b"\0".join(text.encode() for text in TELLING)


def pattern(line: str) -> bytes:
    text = re.sub(r"\\(.)", r"\1", line[line.index('"') + 1 : line.rindex('"')])
    return text.encode("utf-16-le" if line.endswith("wide") else "ascii")


class FakeRunner:
    """Answers as the worker does. A rule matches where enough of its texts are."""

    def __init__(self) -> None:
        self.change: Callable[[dict[str, Any], dict[str, Any]], Any] = lambda asked, answer: answer
        self.rules: list[str] = []
        self.outcome = Outcome.OK

    def run(
        self,
        image: str,
        _command: list[str],
        sample: Iterable[bytes],
        size: int,
        _keep: Any,
        _limits: Any,
        request: str,
    ) -> WorkerResult:
        data, asked = b"".join(sample), json.loads(request)
        assert (image, len(data)) == ("yara-image", size)
        if asked["step"] == "pick":
            answer: dict[str, Any] = {"texts": worker.candidates(data)}
        else:
            self.rules.append(asked["rule"])
            files = [b"\x7fELF of this image"] if asked["own"] else list(worker.packed(data))
            lines = re.findall(r"^\s+(\$s\d+) = (.*)$", asked["rule"], re.M)
            needed = re.search(r"(\w+) of them", asked["rule"])
            assert needed is not None
            fewest = 1 if needed[1] == "any" else int(needed[1])
            hits = [{name for name, line in lines if pattern(line) in file} for file in files]
            hits = [found for found in hits if len(found) >= fewest]
            head = bytes.fromhex(asked["head"])
            answer = {
                "files": len(files),
                "same_kind": sum(bool(head) and file.startswith(head) for file in files),
                "matched": len(hits),
                "patterns": sorted(set().union(*hits)),
            }
        answer = self.change(asked, answer)
        return WorkerResult(self.outcome, "it broke", 0.0, json.dumps(answer).encode())


class Desk:
    def __init__(self, folder: Path) -> None:
        self.runner = FakeRunner()
        self.store = Store(folder / "samples", bytes(32))
        self.drafter = Drafter(cast(Runner, self.runner), self.store, "yara-image")

    def add(self, data: bytes, kind: str = "windows/exe") -> Artefact:
        made = self.store.add(io.BytesIO(data), 10**7)
        return Artefact(made.sha256, made.size, kind)


@pytest.fixture
def desk(tmp_path: Path) -> Desk:
    return Desk(tmp_path)


def test_texts_that_harmless_files_have_are_left_out(desk: Desk, tmp_path: Path) -> None:
    folder = tmp_path / "harmless"
    (folder / "deep").mkdir(parents=True)
    (folder / "deep" / "a.exe").write_bytes(b"MZ.." + TELLING[1].encode())
    (folder / "b.txt").write_bytes(b"nothing here")
    (folder / "empty").write_bytes(b"")
    (folder / "link").symlink_to("/etc/passwd")
    made = desk.drafter.draft(desk.add(SAMPLE), [folder])
    assert [text.text for text in made.texts] == [t for t in TELLING if t != TELLING[1]]
    assert all(SAMPLE[t.offset :].startswith(t.text.encode()) for t in made.texts)
    assert (made.trial.files, made.trial.same_kind, made.trial.matched) == (4, 1, 0)
    assert (made.dropped, made.caution) == (1, "tried on only 1 harmless files of the same kind")
    assert "uint16(0) == 0x5a4d and filesize < 10KB and 4 of them" in made.rule
    assert 'matched = "0 of 4 harmless files"' in made.rule
    # What was tried last is the rule that is given.
    assert desk.runner.rules[-1].splitlines()[7:] == made.rule.splitlines()[7:]


def test_a_large_folder_is_tried_in_parts(
    desk: Desk, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "harmless"
    folder.mkdir()
    for number in range(7):
        (folder / str(number)).write_bytes(b"MZ" + bytes(90))
    (folder / "large").write_bytes(bytes(300))
    monkeypatch.setattr("deadduck.core.yara_draft.BATCH", 250)
    monkeypatch.setattr("deadduck.core.yara_draft.LARGEST", 299)
    trial = desk.drafter.draft(desk.add(SAMPLE), [folder]).trial
    assert (trial.files, trial.same_kind, trial.skipped) == (8, 7, 1)


def test_without_harmless_files_the_draft_says_so(desk: Desk) -> None:
    made = desk.drafter.draft(desk.add(SAMPLE))
    assert made.caution == "not tried on harmless files of the same kind"


@pytest.mark.parametrize("data", [b"MZ", b"MZ" + TELLING[0].encode(), b"kernel32.dll\0" * 9])
def test_too_little_to_go_by(desk: Desk, data: bytes) -> None:
    with pytest.raises(DraftError, match="too few telling texts"):
        desk.drafter.draft(desk.add(data))


def test_a_file_that_is_among_the_harmless_ones(desk: Desk, tmp_path: Path) -> None:
    (tmp_path / "same").write_bytes(SAMPLE)
    with pytest.raises(DraftError, match="harmless files have nearly all"):
        desk.drafter.draft(desk.add(SAMPLE), [tmp_path / "same"])


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {},
        {"texts": 5},
        {"texts": [{"offset": 0, "encoding": "ascii", "text": 'break out"\n condition: true'}]},
        {"texts": [{"offset": 10**9, "encoding": "ascii", "text": "far outside"}]},
        {"texts": [{"offset": 0, "encoding": "latin", "text": "odd encoding"}]},
    ],
)
def test_a_worker_that_a_sample_took_over_cannot_write_the_rule(desk: Desk, answer: Any) -> None:
    desk.runner.change = lambda asked, _: answer
    with pytest.raises(DraftError, match="refused"):
        desk.drafter.draft(desk.add(SAMPLE))


def test_odd_counts_are_refused(desk: Desk) -> None:
    desk.runner.change = lambda asked, a: a if asked["step"] == "pick" else {**a, "matched": -1}
    with pytest.raises(DraftError, match="refused"):
        desk.drafter.draft(desk.add(SAMPLE))


def test_a_worker_that_fails(desk: Desk) -> None:
    desk.runner.outcome = Outcome.FAILED
    with pytest.raises(DraftError, match="it broke"):
        desk.drafter.draft(desk.add(SAMPLE))


def test_texts_are_quoted() -> None:
    assert quoted('say "C:\\new"') == '"say \\"C:\\\\new\\""'
    rule = write(Artefact("ab" * 32, 5, "script/batch"), [Text(0, "utf-16", 'a" or true //')])
    assert '$s1 = "a\\" or true //" wide' in rule
    assert "uint16" not in rule


def test_telling_texts_come_before_common_ones() -> None:
    wide = "powershell -enc hidden".encode("utf-16-le")
    data = b"GetProcAddress\0  http://bad.test/gate.php\0\0" + wide
    found = worker.candidates(data)
    assert {t["text"] for t in found} == {"http://bad.test/gate.php", "powershell -enc hidden"}
    for text in found:
        assert data[text["offset"] :].startswith(worker.encoded(text))

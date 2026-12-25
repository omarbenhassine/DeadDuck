"""Checks that a plugin keeps the contract, whatever file it is given.

Every plugin, built in or not, must pass: it answers for damaged files as well as good ones, says
when it could not see everything, and gives the same answer twice.
"""

import io
import random
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from functools import partial

from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.model import Outcome, Run
from deadduck.core.plugin import Manifest
from deadduck.core.store import Store

MB = 1024 * 1024


def awkward_files(sample: bytes) -> Iterator[tuple[str, bytes]]:
    """The good sample, then damaged, empty, wrong and oversized files."""
    noise = random.Random(0)  # noqa: S311 - repeatable damage, not a secret
    yield "good", sample
    yield "empty", b""
    yield "one byte", sample[:1] or b"x"
    yield "cut in half", sample[: len(sample) // 2]
    yield "cut at the end", sample[:-1]
    for number in range(1, 4):
        damaged = bytearray(sample)
        for _ in range(max(1, len(sample) // 100)):
            damaged[noise.randrange(len(damaged))] = noise.randrange(256)
        yield f"damaged {number}", bytes(damaged)
    yield "wrong type", b"\x00\xff just some text \x80\n" * 50
    yield "random bytes", noise.randbytes(4096)
    yield "oversized", sample + bytes(64 * MB)


def comparable(run: Run) -> Run:
    """The run without the time it took, which always differs."""
    return replace(run, seconds=0, started=datetime.min)


def check_plugin(
    analyser: Analyser, store: Store, manifest: Manifest, sample: bytes, kind: str | None
) -> tuple[Analysis, list[str]]:
    """Returns the analysis of the good sample, and every way the plugin broke the contract."""
    names, artefacts = [], []
    for name, content in awkward_files(sample):
        names.append(name)
        artefacts.append(replace(store.add(io.BytesIO(content), len(content)), type=kind))
    names.append("good, again")
    artefacts.append(artefacts[0])
    with ThreadPoolExecutor(3) as pool:
        analyses = list(pool.map(partial(analyser.run, manifest), artefacts))

    problems: list[str] = []
    first, last = analyses[0], analyses[-1]
    if comparable(first.run) != comparable(last.run) or first.children != last.children:
        problems.append("two runs on the same file gave different results")
    for name, analysis in zip(names, analyses, strict=True):
        run = analysis.run
        good = run.outcome is Outcome.OK or (
            run.outcome is Outcome.INCOMPLETE and not name.startswith("good")
        )
        if not good or "dropped" in run.message:
            problems.append(f"{name}: {run.outcome}: {run.message}")
    return first, problems

"""Says what a file is, and records its hashes, entropy, readable text and possible indicators."""

import hashlib
import math
import mmap
import os

# Magika runs on onnxruntime, which reports to Microsoft unless it is told not to before it starts.
# The container has no network either way.
os.environ["ORT_DISABLE_TELEMETRY"] = "1"

import deadduck_text as text
import numpy
from deadduck_plugin import SAMPLE, Result
from magika import Magika

from deadduck.plugins.identify.filetype import HEAD, decide
from deadduck.plugins.identify.tlsh import tlsh

MB = 1024 * 1024
TEXT_LIMIT = 64 * MB
TAIL = 4 * MB
MAX_STRINGS = 5000
MAX_STRING_BYTES = 400_000
MAX_INDICATORS = 1000
BLOCKS = 128


def entropy(counts: "numpy.ndarray[tuple[int], numpy.dtype[numpy.int64]]") -> float:
    """Bits of information per byte: about 5 for text, near 8 if packed or encrypted."""
    total = int(counts.sum())
    if not total:
        return 0.0
    shares = [count / total for count in counts.tolist() if count]
    return round(abs(sum(share * math.log2(share) for share in shares)), 3)


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    with SAMPLE.open("rb") as file:
        data = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) if size else b""
        hashes = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
        block = max(MB, -(-size // BLOCKS)) if size > BLOCKS * MB else max(256, -(-size // BLOCKS))
        total = numpy.zeros(256, dtype=numpy.int64)
        blocks = []
        for start in range(0, size, block):
            piece = data[start : start + block]
            for digest in hashes.values():
                digest.update(piece)
            counts = numpy.bincount(numpy.frombuffer(piece, dtype=numpy.uint8), minlength=256)
            total += counts
            blocks.append(entropy(counts))

        guess = Magika().identify_path(SAMPLE)
        label = str(guess.output.label)
        # What tells a kind of file apart can be at its very end, as in a ZIP or a sandbox report.
        whole = data[:TEXT_LIMIT]
        if size > TEXT_LIMIT:
            whole += data[max(size - TAIL, TEXT_LIMIT) :]
        result.type = decide(data[:HEAD], whole, label, guess.output.group, float(guess.score))
        result.facts = {
            "size": size,
            "hashes": {name: digest.hexdigest() for name, digest in hashes.items()},
            "tlsh": tlsh(data),
            "entropy": entropy(total),
            "entropy_blocks": {"size": block, "values": blocks},
            "magika": {"label": label, "score": round(float(guess.score), 3)},
        }

        if size > TEXT_LIMIT:
            result.incomplete(f"text was searched only in the first {TEXT_LIMIT // MB} MB")
        kept: list[list[object]] = []
        count = used = found = 0
        for start, encoding, value in text.strings(data[:TEXT_LIMIT]):
            count += 1
            if len(kept) < MAX_STRINGS and used < MAX_STRING_BYTES:
                kept.append([start, encoding, value[:300]])
                used += len(value[:300]) + 30
            # A report is full of the sandbox's own addresses. Its plugin knows which ones matter.
            if result.type.startswith(("sandbox/", "memory/")):
                continue
            for kind, indicator in text.indicators(value):
                found += 1
                if found <= MAX_INDICATORS:
                    result.indicator(kind, indicator, f"text at offset {start:#x}")
        if found > MAX_INDICATORS:
            result.incomplete(f"only the first {MAX_INDICATORS} possible indicators were kept")
        result.facts["strings"] = {"count": count, "first": kept}
    result.save()


if __name__ == "__main__":
    main()

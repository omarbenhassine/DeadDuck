"""Shows what compiled Python code uses: its functions, and the names and texts in each."""

from deadduck_marshal import Code
from deadduck_text import Source

MAX_LISTED = 4 * 1024 * 1024


class Listing(Source):
    """A readable listing, where every position leads back to the function it is about."""

    places: list[tuple[int, int, int]]

    def at(self, start: int, end: int) -> dict[str, object]:
        for begin, first, last in reversed(self.places):
            if begin <= start:
                return {"kind": "offset", "start": first, "length": max(1, last - first)}
        return {"kind": "offset", "start": 0, "length": 1}


def listing(code: Code) -> tuple[Listing, bool]:
    """The listing, and whether it is complete."""
    parts: list[str] = []
    places: list[tuple[int, int, int]] = []
    size = 0
    for item in code.everything():
        # Names come in the order they are first used. The bracket lets rules for source code work.
        names = " ".join(f"{name}(" for name in item.names if isinstance(name, str))
        texts = "\n    ".join(repr(text)[:20_000] for text in item.constants if is_text(text))
        part = f"def {item.name}\n    {names}\n    {texts}\n\n"
        if size + len(part) > MAX_LISTED:
            return made(parts, places), False
        places.append((size, item.start, item.end))
        parts.append(part)
        size += len(part)
    return made(parts, places), True


def made(parts: list[str], places: list[tuple[int, int, int]]) -> Listing:
    found = Listing("".join(parts), 0, 2)  # width 2, so that it is saved as UTF-8
    object.__setattr__(found, "places", places)
    return found


def is_text(value: object) -> bool:
    return isinstance(value, str | bytes) and len(value) > 0

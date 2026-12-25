"""Makes text that came from a sample safe to show."""

import unicodedata


def printable(text: str, longest: int = 200) -> str:
    """``text`` on one line, with anything that could move the cursor or reorder it spelled out."""
    shown = "".join(
        letter
        if letter == " " or unicodedata.category(letter)[0] not in "CZ"
        else f"\\u{{{ord(letter):x}}}"
        for letter in text[: longest + 1]
    )
    return shown if len(shown) <= longest else shown[: longest - 1] + "…"

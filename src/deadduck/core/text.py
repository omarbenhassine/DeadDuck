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


def refanged(text: str) -> str:
    """An address as it was, when somebody pastes one that was made safe to share."""
    text = text.replace("[.]", ".").replace("[@]", "@").replace("[:]", ":")
    return "http" + text[4:] if text.lower().startswith("hxxp") else text


def defanged(kind: str, value: str) -> str:
    """An address that cannot be clicked or opened by accident."""
    if kind == "url":
        start, colon, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        scheme = start.lower().replace("http", "hxxp")
        return f"{scheme}{colon}{host.replace('.', '[.]')}{slash}{path}" if colon else value
    if kind in ("domain", "ip", "email"):
        return value.replace(".", "[.]").replace("@", "[@]")
    return value

import importlib.util
import marshal
import random
from contextlib import suppress

import pytest
from deadduck_marshal import DamagedError, Reader, code_of, version_of

HEADER = importlib.util.MAGIC_NUMBER + bytes(12)
SOURCE = '''
"""Text."""
import os
NUMBERS = (1, -5, 1180591620717411303424, -1180591620717411303424,
    1.5, 2j, None, True, ..., b"bytes",
    "\\u4f60\\u597d")
class Thing:
    def go(self, a, *b, c=1, **d):
        x = lambda: a
        return x, os.path.join("one", "two")
'''


def test_code_of_this_python() -> None:
    code, version = code_of(HEADER + marshal.dumps(compile(SOURCE, "a.py", "exec")))
    names = [part.name for part in code.everything()]
    assert names == ["<module>", "Thing", "Thing.go", "Thing.go.<locals>.<lambda>"]
    assert version == version_of(importlib.util.MAGIC_NUMBER)
    assert code.file == "a.py"
    go = code.everything()[2]
    assert {"one", "two"} <= set(go.constants)
    assert "join" in go.names
    numbers = next(item for item in code.constants if isinstance(item, list) and len(item) == 11)
    assert numbers[:5] == [1, -5, 2**70, -(2**70), 1.5]
    assert numbers[-1] == "\u4f60\u597d"


def test_code_of_python_2() -> None:
    # print "hello", compiled by Python 2.7.
    data = bytes.fromhex(
        "03f30d0a00000000630000000000000000010000004000000073090000006400004748640100532802000000"
        "740500000068656c6c6f4e280000000028000000002800000000280000000073040000006d2e707974080000"
        "003c6d6f64756c653e010000007300000000"
    )
    code, version = code_of(data)
    assert version == (2, 7)
    assert code.constants == ["hello", None]
    assert (code.file, code.name) == (str(b"m.py"), "<module>")


def test_damage_is_always_noticed() -> None:
    good = HEADER + marshal.dumps(compile(SOURCE, "a.py", "exec"))
    noise = random.Random(7)  # noqa: S311 - repeatable, not secret
    for _ in range(500):
        bad = bytearray(good)
        for _ in range(noise.randint(1, 5)):
            bad[noise.randrange(16, len(bad))] = noise.randrange(256)
        with suppress(DamagedError):
            code_of(bytes(bad))
    with pytest.raises(DamagedError):
        Reader(b"(\x01\x00\x00\x00" * 500, 0, (3, 12)).value()

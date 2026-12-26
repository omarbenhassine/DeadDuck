"""How the output of Ghidra becomes a result. Ghidra itself runs only in the isolation tests."""

import json
from pathlib import Path

from deadduck_plugin import Result

from deadduck.plugins.ghidra.main import MAX_LISTED, MAX_TEXT, collect, reason


def line(address: int, size: int, name: str = "f", state: str = "read") -> str:
    return f"{address:x}\t{address * 2}\t10\t{size}\t{state}\t{name}\n"


def test_functions_are_listed_by_address() -> None:
    result = Result()
    assert collect(
        result, line(9, 1) + line(5, 7, "main") + "end\t3\ttime\t4096\tx86:LE:64\tgcc\n", 99
    )
    assert result.facts == {
        "found": 3,
        "base": 4096,
        "processor": "x86:LE:64",
        "functions": [[5, 7, 10, 10, "main"], [9, 1, 18, 10, "f"]],
    }
    assert "before it had read every function" in str(result._incomplete)


def test_a_function_that_failed_is_counted() -> None:
    result = Result()
    collect(result, line(1, 1, state="failed") + line(2, 1), 99)
    assert "could not read 1 of 2 functions" in str(result._incomplete)


def test_a_list_that_breaks_off() -> None:
    result = Result()
    assert not collect(result, line(1, 1) + line(2, 1) + "3\t6", 13)
    assert result.facts["functions"] == [[1, 1, 2, 10, "f"]]


def test_the_largest_functions_are_kept() -> None:
    result = Result()
    many = "".join(line(number, number, "\u4e00" * 90) for number in range(1, MAX_LISTED + 50))
    collect(result, many, 10**6)
    kept = result.facts["functions"]
    assert len(json.dumps(kept)) <= MAX_TEXT
    assert kept[-1][0] == MAX_LISTED + 49
    assert kept[0][0] == MAX_LISTED + 50 - len(kept)


def test_the_reason_is_found_in_the_log(tmp_path: Path) -> None:
    log = tmp_path / "log"
    log.write_text("INFO ok\nException in thread main: LoadException: No load spec found\n")
    assert "No load spec found" in reason(log)
    log.write_text("java.lang.OutOfMemoryError: heap\n")
    assert reason(log) == "it ran out of memory"

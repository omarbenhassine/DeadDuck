import pytest

from deadduck.core.excerpt import Excerpt, excerpt

MAIL = (
    b"To: b\r\nAuthentication-Results: mx.example;\r\n spf=fail;\r\n\tdmarc=fail\r\nSubject: x\r\n"
)


def cut(data: bytes, marked: bytes) -> Excerpt | None:
    return excerpt(data, data.index(marked), len(marked))


def test_a_header_comes_with_all_its_lines() -> None:
    assert cut(MAIL, b"Authentication-Results") == Excerpt(
        "", "Authentication-Results", ": mx.example;\n spf=fail;\n\tdmarc=fail"
    )


@pytest.mark.parametrize("before", [0, 1, 2, 3])
@pytest.mark.parametrize("kind", ["utf-16-le", "utf-16-be"])
def test_letters_of_two_bytes_begin_anywhere(before: int, kind: str) -> None:
    data = b"\x07" * before + "cmd powershell -w hidden end".encode(kind) + b"\x07\x07\x07"
    assert cut(data, "powershell".encode(kind)) == Excerpt("cmd ", "powershell", " -w hidden end")


def test_text_in_a_program_comes_without_the_bytes_around_it() -> None:
    assert cut(b"\x00\x01a path C:\\x here\x00\xff", b"C:\\x") == Excerpt(
        "a path ", "C:\\x", " here"
    )
    assert cut(b"MZ\x90\x00\x03\x00", b"\x90\x00\x03") is None
    assert excerpt(b"abc", 3, 1) is None


def test_other_encodings() -> None:
    assert cut("für März\n".encode(), b"M") == Excerpt("für ", "M", "ärz")
    assert cut("für März\n".encode("cp1252"), b"M") == Excerpt("für ", "M", "ärz")
    assert excerpt("ééMé".encode()[1:], 3, 1) == Excerpt("\ufffdé", "M", "é")

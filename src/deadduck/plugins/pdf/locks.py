"""Opens encrypted PDF files. Most need no password: readers open them with an empty one."""

import hashlib
from typing import Any

from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from deadduck.plugins.pdf.syntax import Dict

PADDING = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")


def rc4(key: bytes, data: bytes) -> bytes:
    if len(key) * 8 not in ARC4.key_sizes:
        return _any_rc4(key, data)
    return Cipher(ARC4(key), None).decryptor().update(data)


def _any_rc4(key: bytes, data: bytes) -> bytes:
    """RC4 for the few key sizes that the library does not offer. Slower."""
    state, spot = list(range(256)), 0
    for at in range(256):
        spot = (spot + state[at] + key[at % len(key)]) & 255
        state[at], state[spot] = state[spot], state[at]
    made, spot = bytearray(data), 0
    for count in range(len(data)):
        at = (count + 1) & 255
        spot = (spot + state[at]) & 255
        state[at], state[spot] = state[spot], state[at]
        made[count] ^= state[(state[at] + state[spot]) & 255]
    return bytes(made)


def aes(key: bytes, vector: bytes, data: bytes) -> bytes:
    whole = data[: len(data) // 16 * 16]
    return Cipher(algorithms.AES(key), modes.CBC(vector)).decryptor().update(whole)


class Lock:
    """The key of a file, for one password."""

    def __init__(self, about: Dict, file_id: bytes, password: bytes) -> None:
        def number(key: str, usual: int) -> int:
            value: Any = about.get(key)
            return value if isinstance(value, int) else usual

        def text(key: str) -> bytes:
            value: Any = about.get(key)
            return value if isinstance(value, bytes) else b""

        self.version, self.revision = number("V", 0), number("R", 0)
        self.size = min(max(number("Length", 40) // 8, 5), 32)
        self.method = "V2"
        if self.version >= 4:
            self.size = 16 if self.version == 4 else 32
            self.method = self._named(about)
        self.owner, self.user = text("O"), text("U")
        if self.revision >= 5:
            self.key = self._new_key(password, text("OE"), text("UE"))
        else:
            permissions = (number("P", 0) & 0xFFFFFFFF).to_bytes(4, "little")
            hidden = about.get("EncryptMetadata") is False and self.revision >= 4
            tail = permissions + file_id + (b"\xff" * 4 if hidden else b"")
            self.key = self._old_key(password, tail)

    @staticmethod
    def _named(about: Dict) -> str:
        filters, name = about.get("CF"), about.get("StmF") or "Identity"
        chosen = filters.get(name) if isinstance(filters, Dict) else None
        return str(chosen.get("CFM") or "None") if isinstance(chosen, Dict) else "None"

    def _old_key(self, password: bytes, tail: bytes) -> bytes:
        key = self._digest((password + PADDING)[:32] + self.owner[:32] + tail)
        if self.revision == 2:
            fits = rc4(key, self.user[:32]) == PADDING
        else:
            check = self._check(tail)
            for step in range(20):
                check = rc4(bytes(byte ^ step for byte in key), check)
            fits = check == self.user[:16]
        return key if fits else b""

    def _digest(self, data: bytes) -> bytes:
        size = 5 if self.revision == 2 else self.size
        found = hashlib.md5(data).digest()  # noqa: S324 - the format demands it
        for _ in range(50 if self.revision >= 3 else 0):
            found = hashlib.md5(found[:size]).digest()  # noqa: S324
        return found[:size]

    @staticmethod
    def _check(tail: bytes) -> bytes:
        file_id = tail[4:].removesuffix(b"\xff" * 4)
        return hashlib.md5(PADDING + file_id).digest()  # noqa: S324

    def _new_key(self, password: bytes, owner_key: bytes, user_key: bytes) -> bytes:
        password = password[:127]
        for check, extra, packed in (
            (self.user, b"", user_key),
            (self.owner, self.user[:48], owner_key),
        ):
            if len(check) < 48 or len(packed) < 32:
                continue
            if self._hash(password, check[32:40], extra) == check[:32]:
                middle = self._hash(password, check[40:48], extra)
                return aes(middle, bytes(16), packed[:32])
        return b""

    def _hash(self, password: bytes, salt: bytes, extra: bytes) -> bytes:
        found = hashlib.sha256(password + salt + extra).digest()
        if self.revision < 6:
            return found
        step = 0
        while True:
            data = (password + found + extra) * 64
            tool = Cipher(algorithms.AES(found[:16]), modes.CBC(found[16:32])).encryptor()
            mixed = tool.update(data)
            kind = (hashlib.sha256, hashlib.sha384, hashlib.sha512)[sum(mixed[:16]) % 3]
            found = kind(mixed).digest()
            step += 1
            if step >= 64 and mixed[-1] <= step - 32:
                return found[:32]

    def open(self, data: bytes, number: int, generation: int) -> bytes:
        """Decrypt one text or stream of the object with this number."""
        if self.method in ("None", "Identity"):
            return data
        if self.method == "AESV3" or self.version >= 5:
            key = self.key
        else:
            tail = number.to_bytes(4, "little")[:3] + generation.to_bytes(4, "little")[:2]
            tail += b"sAlT" if self.method == "AESV2" else b""
            made = hashlib.md5(self.key + tail).digest()  # noqa: S324
            key = made[: min(len(self.key) + 5, 16)]
        if self.method == "V2":
            return rc4(key, data)
        if len(data) < 32:
            return b""
        plain = aes(key, data[:16], data[16:])
        return plain[: -plain[-1]] if plain and 0 < plain[-1] <= 16 else plain

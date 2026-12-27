"""Encrypted storage for samples.

Encryption keeps a sample from being run by accident, and stops antivirus and search tools from
touching it. It does not protect samples from someone who controls the analyst's account, because
the key is on the same computer.

Each file is ``MAGIC + salt + chunks``. Every file has its own key, derived from the master key and
the random salt. Chunks use AES-256-GCM, and each chunk's nonce holds its number and whether it is
the last one, so chunks cannot be reordered, dropped or cut off without being noticed.
"""

import hashlib
import os
import secrets
import stat
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

import pyzipper
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from deadduck.core.model import Artefact, check_sha256

MAGIC = b"DDUCK\x00\x01\n"
SALT_SIZE = 32
KEY_SIZE = 32
TAG_SIZE = 16
CHUNK = 1024 * 1024
EXPORT_PASSWORD = b"infected"  # The usual convention. It prevents accidents and is not a secret.


class StoreError(Exception):
    pass


class TooLargeError(StoreError):
    pass


def load_key(path: Path, samples: Path) -> bytes:
    """Read the master key, or create one if there is none and nothing was locked with it yet."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists() and _holds_samples(samples):
        raise StoreError(
            f"The key {path} is missing, and the stored samples cannot be opened without it. "
            "Put the key back from a backup. If it is lost for good, rename the folder "
            f"{path.parent}, and DeadDuck starts an empty one"
        )
    with suppress(FileExistsError):
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "wb") as file:
            file.write(secrets.token_bytes(KEY_SIZE))
            file.flush()
            os.fsync(file.fileno())
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise StoreError(f"{path} can be read by other users. Run: chmod 600 {path}")
    key = path.read_bytes()
    if len(key) != KEY_SIZE:
        raise StoreError(f"{path} is damaged. Restore it from a backup to open stored samples.")
    return key


def _holds_samples(folder: Path) -> bool:
    return any(path.is_file() for path in folder.glob("??/*"))


class Store:
    def __init__(self, folder: Path, key: bytes) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError(f"the key must be {KEY_SIZE} bytes")
        self._folder = folder
        self._key = key
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _path(self, sha256: str) -> Path:
        check_sha256(sha256)
        return self._folder / sha256[:2] / sha256

    def _cipher(self, salt: bytes) -> AESGCM:
        derived = HKDF(SHA256(), KEY_SIZE, salt, b"deadduck sample store v1").derive(self._key)
        return AESGCM(derived)

    def __contains__(self, sha256: str) -> bool:
        return self._path(sha256).is_file()

    def add(self, source: BinaryIO, max_size: int) -> Artefact:
        """Encrypt and keep everything in ``source``. The original bytes never touch the disk."""
        digest = hashlib.sha256()
        size = 0
        salt = secrets.token_bytes(SALT_SIZE)
        cipher = self._cipher(salt)
        handle, name = tempfile.mkstemp(prefix=".adding-", dir=self._folder)
        temporary = Path(name)
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(MAGIC + salt)
                chunk = _read_exactly(source, CHUNK)
                number = 0
                while True:
                    size += len(chunk)
                    if size > max_size:
                        raise TooLargeError(f"larger than the limit of {max_size} bytes")
                    digest.update(chunk)
                    following = _read_exactly(source, CHUNK)
                    file.write(cipher.encrypt(_nonce(number, last=not following), chunk, MAGIC))
                    if not following:
                        break
                    chunk = following
                    number += 1
                file.flush()
                os.fsync(file.fileno())
            sha256 = digest.hexdigest()
            target = self._path(sha256)
            if target.exists():
                temporary.unlink()
            else:
                target.parent.mkdir(mode=0o700, exist_ok=True)
                temporary.replace(target)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        return Artefact(sha256, size)

    def read(self, sha256: str) -> Iterator[bytes]:
        """Yield the original bytes in chunks. Raises StoreError if anything was altered.

        Each chunk is checked before it is yielded. The whole file is checked against its hash only
        at the end, so callers must not act on the result until the iterator finishes.
        """
        path = self._path(sha256)
        digest = hashlib.sha256()
        try:
            file = path.open("rb")
        except FileNotFoundError:
            raise StoreError(f"{sha256} is not in the store") from None
        with file:
            if file.read(len(MAGIC)) != MAGIC:
                raise StoreError(f"{sha256} is damaged or was made by a newer DeadDuck")
            cipher = self._cipher(file.read(SALT_SIZE))
            sealed = file.read(CHUNK + TAG_SIZE)
            number = 0
            while True:
                following = file.read(CHUNK + TAG_SIZE)
                try:
                    chunk = cipher.decrypt(_nonce(number, last=not following), sealed, MAGIC)
                except InvalidTag:
                    raise StoreError(f"{sha256} is damaged, or the key is wrong") from None
                digest.update(chunk)
                yield chunk
                if not following:
                    break
                sealed = following
                number += 1
        if digest.hexdigest() != sha256:
            raise StoreError(f"{sha256} does not contain the file it is named after")

    def read_part(self, sha256: str, start: int, length: int) -> bytes:
        """Some bytes of a sample, to show as evidence. Only the chunks that hold them are read."""
        if start < 0 or length <= 0:
            return b""
        kept, number = b"", start // CHUNK
        for chunk in self.read_from(sha256, number):
            at = number * CHUNK
            kept += chunk[max(start - at, 0) : start + length - at]
            number += 1
            if number * CHUNK >= start + length:
                break
        return kept

    def read_from(self, sha256: str, first: int) -> Iterator[bytes]:
        """The chunks from number ``first`` on, each checked by itself. See ``read``."""
        path = self._path(sha256)
        if not path.is_file():
            raise StoreError(f"{sha256} is not in the store")
        with path.open("rb") as file:
            if file.read(len(MAGIC)) != MAGIC:
                raise StoreError(f"{sha256} is damaged or was made by a newer DeadDuck")
            cipher = self._cipher(file.read(SALT_SIZE))
            sealed = path.stat().st_size - len(MAGIC) - SALT_SIZE
            chunks = -(-sealed // (CHUNK + TAG_SIZE))
            file.seek(first * (CHUNK + TAG_SIZE), os.SEEK_CUR)
            for number in range(first, chunks):
                piece = file.read(CHUNK + TAG_SIZE)
                try:
                    yield cipher.decrypt(_nonce(number, last=number == chunks - 1), piece, MAGIC)
                except InvalidTag:
                    raise StoreError(f"{sha256} is damaged, or the key is wrong") from None

    def find(
        self, sha256: str, wanted: Sequence[bytes], start: int = 0, *, exact: bool = False
    ) -> tuple[int, int] | None:
        """Where any of these comes next, and how long it is. ``exact`` minds capital letters."""
        wanted = [text if exact else text.lower() for text in wanted if text]
        if not wanted:
            return None
        overlap = max(map(len, wanted)) - 1
        at = start // CHUNK * CHUNK
        window = b""
        for chunk in self.read_from(sha256, start // CHUNK):
            window += chunk if exact else chunk.lower()
            places = [(window.find(text, max(start - at, 0)), len(text)) for text in wanted]
            if found := [place for place in places if place[0] >= 0]:
                place, length = min(found)
                return at + place, length
            cut = max(len(window) - overlap, 0)
            window, at = window[cut:], at + cut
        return None

    def export(self, sha256: str, target: Path) -> None:
        """Write the sample to a new AES-encrypted ZIP with the password ``infected``."""
        try:
            with (
                target.open("xb") as file,
                pyzipper.AESZipFile(
                    file, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
                ) as archive,
            ):
                archive.setpassword(EXPORT_PASSWORD)
                # The entry is named by hash, so unpacking never creates a runnable name.
                with archive.open(sha256, "w", force_zip64=True) as entry:
                    for chunk in self.read(sha256):
                        entry.write(chunk)
        except FileExistsError:
            raise StoreError(f"{target} already exists") from None
        except BaseException:
            target.unlink(missing_ok=True)
            raise

    def remove(self, sha256: str) -> None:
        """Delete a sample. Its salt is overwritten first, so leftover bytes cannot be decrypted.

        Some drives and backups keep old copies of overwritten data. Those stay encrypted, but only
        destroying the master key makes them unreadable for certain.
        """
        path = self._path(sha256)
        try:
            with path.open("r+b") as file:
                file.write(secrets.token_bytes(len(MAGIC) + SALT_SIZE))
                file.flush()
                os.fsync(file.fileno())
        except FileNotFoundError:
            raise StoreError(f"{sha256} is not in the store") from None
        path.unlink()


def _nonce(number: int, *, last: bool) -> bytes:
    return number.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _read_exactly(source: BinaryIO, size: int) -> bytes:
    """Read ``size`` bytes, or fewer only at the end. Pipes may return less on each read."""
    parts = []
    while size > 0 and (part := source.read(size)):
        parts.append(part)
        size -= len(part)
    return b"".join(parts)

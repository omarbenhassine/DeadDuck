import hashlib
import io
import stat
from pathlib import Path

import pytest
import pyzipper

from deadduck.core.store import (
    CHUNK,
    MAGIC,
    SALT_SIZE,
    TAG_SIZE,
    Store,
    StoreError,
    TooLargeError,
    load_key,
)

KEY = bytes(range(32))
LIMIT = 10 * CHUNK
SAMPLE = b"MZ harmless stand-in for a Windows program"
HEADER = len(MAGIC) + SALT_SIZE


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "samples", KEY)


def add(store: Store, data: bytes) -> str:
    return store.add(io.BytesIO(data), LIMIT).sha256


def read(store: Store, sha256: str) -> bytes:
    return b"".join(store.read(sha256))


def stored_file(tmp_path: Path, sha256: str) -> Path:
    return tmp_path / "samples" / sha256[:2] / sha256


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK])
def test_round_trip(store: Store, size: int) -> None:
    data = bytes(i % 251 for i in range(1000)) * (size // 1000 + 1)
    data = data[:size]
    artefact = store.add(io.BytesIO(data), LIMIT)
    assert artefact.size == size
    assert artefact.sha256 == hashlib.sha256(data).hexdigest()
    assert artefact.sha256 in store
    assert read(store, artefact.sha256) == data


def test_slow_pipes_are_read_fully(store: Store) -> None:
    class Trickle(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            return super().read(min(size or 1, 7))

    assert read(store, store.add(Trickle(SAMPLE), LIMIT).sha256) == SAMPLE


def test_disk_never_holds_the_sample(store: Store, tmp_path: Path) -> None:
    sha256 = add(store, SAMPLE)
    path = stored_file(tmp_path, sha256)
    assert SAMPLE[:8] not in path.read_bytes()
    assert path.suffix == ""
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_same_file_is_kept_once(store: Store, tmp_path: Path) -> None:
    assert add(store, SAMPLE) == add(store, SAMPLE)
    assert sum(item.is_file() for item in tmp_path.rglob("*")) == 1


def test_size_limit_leaves_nothing_behind(store: Store, tmp_path: Path) -> None:
    with pytest.raises(TooLargeError):
        store.add(io.BytesIO(b"x" * 101), 100)
    assert not [item for item in tmp_path.rglob("*") if item.is_file()]


def test_wrong_key_cannot_read(store: Store, tmp_path: Path) -> None:
    sha256 = add(store, SAMPLE)
    with pytest.raises(StoreError, match="key is wrong"):
        read(Store(tmp_path / "samples", bytes(32)), sha256)


@pytest.mark.parametrize("change", ["flip", "truncate", "drop chunk", "swap chunks", "append"])
def test_tampering_is_noticed(store: Store, tmp_path: Path, change: str) -> None:
    sha256 = add(store, b"a" * CHUNK + b"b" * CHUNK + b"c")
    path = stored_file(tmp_path, sha256)
    data = path.read_bytes()
    size = CHUNK + TAG_SIZE
    first, second = data[HEADER : HEADER + size], data[HEADER + size : HEADER + 2 * size]
    rest = data[HEADER + 2 * size :]
    changed = {
        "flip": data[:-1] + bytes([data[-1] ^ 1]),
        "truncate": data[:-1],
        "drop chunk": data[:HEADER] + first + second,
        "swap chunks": data[:HEADER] + second + first + rest,
        "append": data + b"x",
    }[change]
    path.write_bytes(changed)
    with pytest.raises(StoreError):
        read(store, sha256)


def test_renamed_file_is_noticed(store: Store, tmp_path: Path) -> None:
    path = stored_file(tmp_path, add(store, SAMPLE))
    other = "0" * 64
    target = stored_file(tmp_path, other)
    target.parent.mkdir()
    path.rename(target)
    with pytest.raises(StoreError, match="named after"):
        read(store, other)


@pytest.mark.parametrize("name", ["../../etc/passwd", "", "A" * 64])
def test_only_hashes_are_accepted(store: Store, name: str) -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        name in store  # noqa: B015


def test_export_needs_the_password(store: Store, tmp_path: Path) -> None:
    sha256 = add(store, SAMPLE)
    target = tmp_path / "out.zip"
    store.export(sha256, target)
    with pyzipper.AESZipFile(target) as archive:
        assert archive.namelist() == [sha256]
        with pytest.raises(RuntimeError, match="password"):
            archive.read(sha256)
        assert archive.read(sha256, pwd=b"infected") == SAMPLE


def test_export_never_overwrites(store: Store, tmp_path: Path) -> None:
    target = tmp_path / "report.docx"
    target.write_text("important")
    with pytest.raises(StoreError, match="exists already"):
        store.export(add(store, SAMPLE), target)
    assert target.read_text() == "important"


def test_failed_export_leaves_nothing_behind(store: Store, tmp_path: Path) -> None:
    target = tmp_path / "out.zip"
    with pytest.raises(StoreError, match="not in the store"):
        store.export("0" * 64, target)
    assert not target.exists()


def test_removed_sample_is_gone(store: Store) -> None:
    sha256 = add(store, SAMPLE)
    store.remove(sha256)
    assert sha256 not in store
    with pytest.raises(StoreError, match="not in the store"):
        read(store, sha256)
    with pytest.raises(StoreError, match="not in the store"):
        store.remove(sha256)


def test_key_is_created_once_and_private(tmp_path: Path) -> None:
    path = tmp_path / "config" / "store.key"
    key = load_key(path, tmp_path / "samples")
    assert len(key) == 32
    assert load_key(path, tmp_path / "samples") == key
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_exposed_or_damaged_key_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "store.key"
    load_key(path, tmp_path / "samples")
    path.chmod(0o644)
    with pytest.raises(StoreError, match="other users"):
        load_key(path, tmp_path / "samples")
    path.chmod(0o600)
    path.write_bytes(b"short")
    with pytest.raises(StoreError, match="damaged"):
        load_key(path, tmp_path / "samples")


def test_lost_key_is_not_replaced_while_samples_need_it(tmp_path: Path) -> None:
    path, samples = tmp_path / "key", tmp_path / "samples"
    store = Store(samples, load_key(path, samples))
    sha256 = add(store, SAMPLE)
    kept = path.read_bytes()
    path.unlink()
    with pytest.raises(StoreError, match="is missing"):
        load_key(path, samples)
    assert not path.exists()
    path.write_bytes(kept)
    path.chmod(0o600)
    assert read(Store(samples, load_key(path, samples)), sha256) == SAMPLE


def test_lost_key_is_replaced_once_every_sample_is_deleted(tmp_path: Path) -> None:
    path, samples = tmp_path / "key", tmp_path / "samples"
    store = Store(samples, load_key(path, samples))
    store.remove(add(store, SAMPLE))
    path.unlink()
    assert len(load_key(path, samples)) == 32


def test_part_of_a_large_file(store: Store) -> None:
    data = bytes(range(251)) * (3 * CHUNK // 251 + 1)
    sha256 = store.add(io.BytesIO(data), len(data)).sha256
    for start, length in ((0, 5), (CHUNK - 3, 6), (2 * CHUNK, CHUNK + 5), (len(data) - 2, 50)):
        assert store.read_part(sha256, start, length) == data[start : start + length]
    assert store.read_part(sha256, len(data) + CHUNK, 5) == b""
    assert store.read_part(sha256, -1, 5) == b""


def test_find_across_chunks(store: Store) -> None:
    data = b"." * (CHUNK - 2) + b"Needle" + b"." * CHUNK + b"needle"
    sha256 = store.add(io.BytesIO(data), len(data)).sha256
    assert store.find(sha256, [b"missing", b"NEEDLE"]) == (CHUNK - 2, 6)
    assert store.find(sha256, [b"needle"], CHUNK - 1) == (2 * CHUNK + 4, 6)
    assert store.find(sha256, [b"needle"], exact=True) == (2 * CHUNK + 4, 6)
    assert store.find(sha256, [b"missing"]) is None
    assert store.find(sha256, [b""]) is None

"""Says in plain words what went wrong, and what the analyst can do about it."""

import errno
import sqlite3

DISK_FULL = "The disk is full. What was finished is kept. Make room on it first"
DAMAGED = (
    "The case database is damaged. Put the whole DeadDuck folder back from a backup, or rename"
    " it to start with an empty one. See docs/backup.md"
)


def in_plain_words(error: BaseException) -> str:
    if isinstance(error, OSError):
        if error.errno in (errno.ENOSPC, errno.EDQUOT):
            return DISK_FULL
        if error.strerror:
            return f"{error.filename}: {error.strerror}" if error.filename else error.strerror
    if isinstance(error, sqlite3.Error):
        code = getattr(error, "sqlite_errorcode", 0) & 0xFF  # the rest only gives details
        if code == sqlite3.SQLITE_FULL:
            return DISK_FULL
        if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            return DAMAGED
    return str(error) or type(error).__name__
